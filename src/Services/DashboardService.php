<?php

namespace WebKernelAI\SDK\Services;

use WebKernelAI\SDK\Config;
use WebKernelAI\SDK\Cache\CacheManager;
use WebKernelAI\SDK\Security\Authenticator;
use WebKernelAI\SDK\Security\WafEngine;
use WebKernelAI\SDK\Events\EventDispatcher;
use WebKernelAI\SDK\Http\ApiClient;
use WebKernelAI\SDK\Engine\SeoEngine;
use WebKernelAI\SDK\Update\Updater;

class DashboardService
{
    private Config $config;
    private CacheManager $cache;
    private Authenticator $auth;
    private EventDispatcher $events;
    private ApiClient $api;
    private SeoService $seoService;

    public function __construct(Config $config, CacheManager $cache, EventDispatcher $events, ApiClient $api, SeoService $seoService)
    {
        $this->config     = $config;
        $this->cache      = $cache;
        $this->auth       = new Authenticator($this->config, $this->cache);
        $this->events     = $events;
        $this->api        = $api;
        $this->seoService = $seoService;
    }

    public function boot(): self
    {
        $requestUri = $_SERVER['REQUEST_URI'] ?? '';
        if (strpos($requestUri, $this->config->getApiEndpoint()) === false) {
            return $this;
        }

        $rawBody = file_get_contents('php://input') ?: '';
        $headers = function_exists('getallheaders') ? array_merge($_SERVER, getallheaders()) : $_SERVER;

        $authResult = $this->auth->authenticateRequest($headers, $rawBody);
        if (!$authResult['success']) {
            http_response_code($authResult['code']);
            header('Content-Type: application/json');
            echo json_encode($authResult);
            exit(0);
        }

        $data   = json_decode($rawBody, true) ?? [];
        $action = $data['action'] ?? '';
        
        if (empty($action)) {
            $pathOnly  = parse_url($requestUri, PHP_URL_PATH) ?: $requestUri;
            $pathParts = array_values(array_filter(explode('/', rtrim($pathOnly, '/'))));
            $action    = end($pathParts) ?: '';
        }

        switch ($action) {
            case 'ping':
            case 'capabilities':
            case 'info':
                $response = [
                    'status'       => 'ok',
                    'message'      => 'WebKernelAI PHP SDK Active',
                    'version'      => \WebKernelAI\SDK\Http\RequestTelemetry::SDK_VERSION,
                    'site_id'      => $this->config->getSiteId(),
                    'php_version'  => PHP_VERSION,
                    'server'       => (string) ($_SERVER['SERVER_SOFTWARE'] ?? ''),
                    'telemetry'    => $this->config->isTelemetryEnabled(),
                    // Only actions this SDK implements; the dashboard hides the rest.
                    'capabilities' => [
                        'ping', 'info', 'files', 'meta-sync', 'control-config', 'seo-objects',
                        'security-overview', 'text-controls', 'redirects', 'schemas', 'security-scan-v2', 'infections',
                        'firewall', 'sync_rules', 'purge_cache', 'sdk-update', 'spam-folder'
                    ],
                    'integrity'    => (new Updater($this->config->isRemoteUpdatesEnabled()))->status(),
                    'text_files'   => $this->textFileStatus(),
                    'timestamp'    => time()
                ];
                break;

            // Update to a new release, or install the current one again to undo changes to its files.
            case 'sdk-update':
                try {
                    $response = ['status' => 'success', 'success' => true]
                        + (new Updater($this->config->isRemoteUpdatesEnabled()))->install((string) ($data['release'] ?? ''), (string) ($data['package'] ?? ''));
                } catch (\Throwable $e) {
                    http_response_code(409);
                    $response = ['status' => 'error', 'success' => false, 'code' => 'SDK_UPDATE_REFUSED', 'message' => $e->getMessage()];
                }
                break;

            // The owner says a folder is theirs (open), or takes that back.
            case 'spam-folder':
                $folder = (string) ($data['folder'] ?? '');
                $root   = $this->config->getRootDir();
                $done   = !empty($data['open'])
                    ? \WebKernelAI\SDK\Security\FolderBlock::open($root, $folder, $this->config->getPairingSecret())
                    : \WebKernelAI\SDK\Security\FolderBlock::forget($root, $folder);
                if (!$done) {
                    http_response_code(409);
                }
                $response = ['status' => $done ? 'success' : 'error', 'success' => $done];
                break;

            case 'security-overview':
                $response = [
                    'schemaVersion' => 1,
                    'php_version'   => PHP_VERSION,
                    'core'          => [
                        'platform'    => 'php-sdk',
                        'php_version' => PHP_VERSION,
                        'sdk_version' => \WebKernelAI\SDK\Http\RequestTelemetry::SDK_VERSION,
                        'server'      => (string) ($_SERVER['SERVER_SOFTWARE'] ?? ''),
                    ],
                    'plugins'       => [],
                    'findings'      => [],
                    'updates_note'  => '',
                    'scanned_at'    => gmdate('c'),
                ];
                break;

            case 'security-scan-v2':
            case 'files':
            case 'infections':
                $offset = (int) ($data['offset'] ?? 0);
                $limit  = (int) ($data['limit'] ?? 200);
                $scanId = $data['scan_id'] ?? ('sdk_scan_' . time());

                $rootDir = $this->config->getRootDir() ?: dirname($_SERVER['SCRIPT_FILENAME'] ?? getcwd());
                $scan = \WebKernelAI\SDK\Security\MalwareScanner::scanSite($rootDir, $offset, $limit, $this->config->getAllowedDirs());

                $response = [
                    'status'      => 'success',
                    'success'     => true,
                    'scan_id'     => $scanId,
                    'total'       => $scan['total'],
                    'scanned'     => $scan['scanned'],
                    'clean_count' => max(0, $scan['scanned'] - count($scan['threats'])),
                    'has_more'    => $scan['has_more'],
                    'files'       => array_map(function ($threat) {
                        return [
                            'path'            => $threat['file_path'] ?? $threat['file'] ?? '',
                            'file'            => $threat['file_path'] ?? $threat['file'] ?? '',
                            'file_path'       => $threat['file_path'] ?? $threat['file'] ?? '',
                            'hash'            => $threat['sha256'] ?? '',
                            'classification'  => ($threat['status'] ?? '') === 'MALICIOUS' ? 'confirmed_malware' : 'suspicious_script',
                            'integrity'       => 'modified',
                            'threat_detected' => true,
                            'malicious'       => ($threat['status'] ?? '') === 'MALICIOUS',
                            'threat_type'     => $threat['signature'] ?? 'suspicious_code',
                            'severity'        => $threat['severity'] ?? 'WARNING',
                            'line_number'     => $threat['line_number'] ?? null,
                            'snippet'         => $threat['snippet'] ?? null,
                            'sha256'          => $threat['sha256'] ?? null,
                            'size'            => $threat['file_size'] ?? null,
                            'heuristics'      => [
                                [
                                    'signature'   => $threat['signature'] ?? 'malware_signature',
                                    'description' => $threat['description'] ?? 'Suspicious code pattern detected',
                                    'severity'    => $threat['severity'] ?? 'WARNING',
                                    'line'        => $threat['line_number'] ?? 1,
                                    'snippets'    => !empty($threat['snippet']) ? [$threat['snippet']] : []
                                ]
                            ]
                        ];
                    }, $scan['threats'])
                ];
                break;

            case 'control-config':
                $rules = $this->cache->get(SeoEngine::CACHE_KEY, []);
                if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
                    if (isset($data['override_enabled'])) {
                        $this->cache->set('wka_override_enabled', (bool) $data['override_enabled'], 0);
                    }
                    if (isset($data['trust_badge_enabled'])) {
                        $this->cache->set('wka_trust_badge_enabled', (bool) $data['trust_badge_enabled'], 86400 * 365);
                    }
                    if (isset($data['trust_badge_theme'])) {
                        $this->cache->set('wka_trust_badge_theme', (string) $data['trust_badge_theme'], 86400 * 365);
                    }
                    if (isset($data['trust_badge_variant'])) {
                        $this->cache->set('wka_trust_badge_variant', (string) $data['trust_badge_variant'], 86400 * 365);
                    }
                    if (isset($data['trust_badge_position'])) {
                        $this->cache->set('wka_trust_badge_position', (string) $data['trust_badge_position'], 86400 * 365);
                    }
                    if (isset($data['config'])) {
                        $rules['config'] = array_merge($rules['config'] ?? [], $data['config']);
                        $this->seoService->updateRules($rules);
                    }
                    $response = [
                        'status'  => 'success',
                        'success' => true,
                        'message' => 'Control configuration updated successfully.',
                        'config'  => $rules['config'] ?? []
                    ];
                } else {
                    $storedConfig = array_merge(
                        is_array($rules['config'] ?? null) ? $rules['config'] : [],
                        SecurityService::textControls($this->cache)
                    );
                    $response = [
                        'status' => 'success',
                        'config' => array_merge([
                            'robots_enabled'          => false,
                            'robots_content'          => "User-agent: *\nAllow: /\n",
                            'llms_enabled'            => false,
                            'llms_content'            => '',
                            'sitemap_enabled'         => true,
                            'xmlrpc_disabled'         => true,
                            'rest_api_hardening'      => true,
                            'file_editing_disabled'   => true,
                            'pingback_disabled'       => true,
                            'author_scan_disabled'    => true,
                            'directory_listing_block' => true,
                        ], $storedConfig)
                    ];
                }
                break;

            case 'firewall':
                if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && isset($data['settings'])) {
                    $this->cache->set('firewall_settings', WafEngine::cleanSettings($data['settings']), 0);
                }
                $firewall = SecurityService::firewallSettings($this->cache);
                $response = [
                    'status'   => 'success',
                    'active'   => $this->config->isWafEnabled() && $firewall['mode'] !== 'off' && $this->cache->get('wka_override_enabled', true) !== false,
                    'settings' => $firewall,
                ];
                break;

            case 'text-controls':
                $rules = $this->cache->get('control_config', []);
                if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
                    $incoming = is_array($data['config'] ?? null) ? $data['config'] : $data;
                    $existing = is_array($rules['config'] ?? null) ? $rules['config'] : [];
                    $previous = $existing;
                    foreach (['robots_enabled', 'robots_content', 'llms_enabled', 'llms_content'] as $key) {
                        if (array_key_exists($key, $incoming)) {
                            $existing[$key] = $incoming[$key];
                        }
                    }
                    $rules['config'] = $existing;
                    // Permanent: these must not silently expire and fall back to old content.
                    $this->cache->set('control_config', $rules, 0);
                    // The sitemap switch lives in the SEO rules the sitemap handler reads.
                    if (array_key_exists('sitemap_enabled', $incoming)) {
                        $seoRules = $this->cache->get(SeoEngine::CACHE_KEY, []);
                        $seoRules = is_array($seoRules) ? $seoRules : [];
                        $seoRules['config'] = array_merge(is_array($seoRules['config'] ?? null) ? $seoRules['config'] : [], ['sitemap_enabled' => (bool) $incoming['sitemap_enabled']]);
                        $this->seoService->updateRules($seoRules);
                        $existing['sitemap_enabled'] = (bool) $incoming['sitemap_enabled'];
                    }
                    $response = [
                        'status'    => 'success',
                        'config'    => $existing,
                        'file_sync' => $this->syncTextFiles($existing, $previous, is_array($data['sync_files'] ?? null) ? $data['sync_files'] : null),
                    ];
                } else {
                    $storedConfig = SecurityService::textControls($this->cache);
                    $response = [
                        'status' => 'success',
                        'config' => array_merge([
                            'robots_enabled' => false,
                            'robots_content' => "User-agent: *\nAllow: /\n",
                            'llms_enabled'   => false,
                            'llms_content'   => '',
                        ], is_array($storedConfig) ? $storedConfig : []),
                    ];
                }
                break;

            case 'redirects':
                $rules = $this->cache->get(SeoEngine::CACHE_KEY, []);
                if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
                    $incomingRedirects = $data['redirects'] ?? [];
                    $redirectRules = [];
                    foreach ($incomingRedirects as $r) {
                        $source = $r['source_path'] ?? $r['source'] ?? '';
                        $target = $r['target_url'] ?? $r['target'] ?? '';
                        $code   = (int) ($r['status_code'] ?? $r['code'] ?? 301);
                        if (!empty($source) && !empty($target)) {
                            // A pattern is kept as written: a slash before "^" would stop it matching.
                            $isRegex = !empty($r['is_regex']);
                            $cleanSource = $isRegex ? SeoEngine::normalizePattern($source) : '/' . ltrim($source, '/');
                            $redirectRules[$cleanSource] = [
                                'source_path' => $cleanSource,
                                'target_url'  => $target,
                                'target'      => $target,
                                'status_code' => $code,
                                'code'        => $code,
                                'is_regex'    => $isRegex,
                            ];
                        }
                    }
                    $rules['redirects'] = $redirectRules;
                    $this->seoService->updateRules($rules);
                    $response = [
                        'status'    => 'success',
                        'success'   => true,
                        'message'   => 'Redirect rules updated successfully.',
                        'redirects' => array_values($redirectRules)
                    ];
                } else {
                    $storedRedirects = $rules['redirects'] ?? [];
                    $response = [
                        'status'    => 'success',
                        'success'   => true,
                        'redirects' => array_values($storedRedirects)
                    ];
                }
                break;

            case 'schemas':
                $rules = $this->cache->get(SeoEngine::CACHE_KEY, []);
                if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
                    $incomingSchemas = $data['schemas'] ?? $data['config'] ?? $data;
                    $rules['schemas'] = $incomingSchemas;
                    $this->seoService->updateRules($rules);
                    $response = [
                        'status'  => 'success',
                        'success' => true,
                        'message' => 'Schema configurations updated successfully.',
                        'schemas' => $rules['schemas']
                    ];
                } else {
                    $storedSchemas = $rules['schemas'] ?? [];
                    $response = [
                        'status'  => 'success',
                        'success' => true,
                        'schemas' => $storedSchemas
                    ];
                }
                break;

            case 'seo-objects':
            case 'seo-meta':
                $rules = $this->cache->get(SeoEngine::CACHE_KEY, []);
                $cachedMeta = $rules['meta'] ?? [];
                
                $protocol = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https://' : 'http://';
                $host     = $_SERVER['HTTP_HOST'] ?? parse_url($this->config->getApiBaseUrl(), PHP_URL_HOST) ?? 'localhost';
                $siteUrl  = rtrim($protocol . $host, '/');
                
                $discoveredUrls = [];
                $sitemapContent = '';
                $sitemapUrls    = [];

                // --- METHOD 1: Read sitemap.xml first (Primary source of truth) ---
                $possibleSitemapPaths = [
                    ($_SERVER['DOCUMENT_ROOT'] ?? '') . '/sitemap.xml',
                    __DIR__ . '/../../../../sitemap.xml',
                    __DIR__ . '/../../../sitemap.xml',
                    dirname($_SERVER['SCRIPT_FILENAME'] ?? '') . '/sitemap.xml',
                ];

                foreach ($possibleSitemapPaths as $sitemapPath) {
                    if (!empty($sitemapPath) && file_exists($sitemapPath)) {
                        $sitemapContent = @file_get_contents($sitemapPath);
                        if ($sitemapContent) break;
                    }
                }

                // HTTP fallback if sitemap wasn't read from disk
                if (empty($sitemapContent)) {
                    $sitemapUrl = $siteUrl . '/sitemap.xml';
                    if (function_exists('curl_init')) {
                        $ch = curl_init();
                        curl_setopt($ch, CURLOPT_URL, $sitemapUrl);
                        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
                        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
                        curl_setopt($ch, CURLOPT_TIMEOUT, 5);
                        curl_setopt($ch, CURLOPT_USERAGENT, 'WebKernelAI-SDK/' . \WebKernelAI\SDK\Http\RequestTelemetry::SDK_VERSION);
                        $sitemapContent = curl_exec($ch) ?: '';
                        curl_close($ch);
                    }
                    if (empty($sitemapContent)) {
                        $opts = ['http' => ['method' => 'GET', 'header' => "User-Agent: WebKernelAI-SDK/" . \WebKernelAI\SDK\Http\RequestTelemetry::SDK_VERSION . "\r\n"]];
                        $sitemapContent = @file_get_contents($sitemapUrl, false, stream_context_create($opts)) ?: '';
                    }
                }

                if (!empty($sitemapContent)) {
                    preg_match_all('/<loc>\s*(.*?)\s*<\/loc>/is', $sitemapContent, $matches);
                    if (!empty($matches[1])) {
                        foreach ($matches[1] as $discoveredLoc) {
                            $sitemapUrls[] = trim($discoveredLoc);
                        }
                    }
                }

                // --- METHOD 2: CodeIgniter 3 routes.php (Only if sitemap.xml is missing) ---
                $ciRouteUrls = [];
                if (empty($sitemapUrls)) {
                    $possibleRouteFiles = [
                        ($_SERVER['DOCUMENT_ROOT'] ?? '') . '/application/config/routes.php',
                        __DIR__ . '/../../../../application/config/routes.php',
                        __DIR__ . '/../../../application/config/routes.php',
                    ];
                    foreach ($possibleRouteFiles as $routeFile) {
                        if (file_exists($routeFile)) {
                            $routeContent = @file_get_contents($routeFile);
                            if ($routeContent) {
                                preg_match_all('/\$route\[[\'\"]([^\'\"]+)[\'\"]\]/i', $routeContent, $routeMatches);
                                if (!empty($routeMatches[1])) {
                                    foreach ($routeMatches[1] as $ciRoute) {
                                        if ($ciRoute === '404_override' || strpos($ciRoute, 'translate_uri_dashes') !== false) {
                                            continue;
                                        }
                                        if ($ciRoute === 'default_controller') {
                                            $ciRouteUrls[] = $siteUrl . '/';
                                        } else {
                                            // Skip parameterized route templates
                                            if (strpos($ciRoute, '(') !== false || strpos($ciRoute, '$') !== false) {
                                                continue;
                                            }
                                            $ciRouteUrls[] = $siteUrl . '/' . ltrim($ciRoute, '/');
                                        }
                                    }
                                }
                            }
                            break;
                        }
                    }
                }

                // Combine discovered URLs: sitemap > CI routes > cached rules
                $discoveredUrls = !empty($sitemapUrls) ? $sitemapUrls : $ciRouteUrls;

                // Include any saved custom rules
                if (is_array($cachedMeta)) {
                    foreach (array_keys($cachedMeta) as $metaUrl) {
                        $discoveredUrls[] = $metaUrl;
                    }
                }

                // Clean and filter discovered URLs (remove placeholders, parameterized CI routes, and invalid URLs)
                $validUrls = [];
                foreach ($discoveredUrls as $rawUrl) {
                    $u = trim($rawUrl);
                    if (empty($u) || strpos($u, '(:') !== false || strpos($u, '$') !== false) {
                        continue; // Skip CodeIgniter regex route placeholders
                    }
                    if (!preg_match('/^https?:\/\//i', $u)) {
                        $u = $siteUrl . '/' . ltrim($u, '/');
                    }
                    // Validate URL format
                    if (filter_var($u, FILTER_VALIDATE_URL)) {
                        $validUrls[] = $u;
                    }
                }

                $discoveredUrls = array_unique($validUrls);

                // Fallback to home page if nothing found
                if (empty($discoveredUrls)) {
                    $discoveredUrls = [$siteUrl . '/'];
                }

                // Build full item list
                $metaList = [];
                foreach ($discoveredUrls as $url) {
                    $path = parse_url($url, PHP_URL_PATH) ?: '/';
                    $existing = $cachedMeta[$url] ?? [];
                    $displayTitle = !empty($existing['title']) 
                        ? $existing['title'] 
                        : ($path === '/' ? 'Home Page' : ucwords(str_replace(['-', '_', '/', '.html', '.php'], ' ', trim($path, '/'))));

                    $metaList[] = [
                        'id'               => abs(crc32($url)),
                        'type'             => 'page',
                        'post_type'        => 'custom_php',
                        'title'            => $displayTitle,
                        'url'              => $url,
                        'meta_title'       => !empty($existing['title']) ? $existing['title'] : $displayTitle,
                        'meta_description' => $existing['description'] ?? '',
                        'canonical'        => $existing['canonical'] ?? $url,
                        'og_title'         => $existing['og_title'] ?? '',
                        'og_description'   => $existing['og_description'] ?? '',
                        'in_sitemap'       => true
                    ];
                }

                $response = [
                    'status'  => 'success',
                    'success' => true,
                    'items'   => $metaList,
                    'total'   => count($metaList)
                ];
                break;

            case 'meta-sync':
                $items = $data['items'] ?? [];
                $rules = $this->cache->get(SeoEngine::CACHE_KEY, []);
                if (!isset($rules['meta']) || !is_array($rules['meta'])) {
                    $rules['meta'] = [];
                }

                $updatedCount = 0;
                foreach ($items as $item) {
                    $targetUrl = !empty($item['url']) ? $item['url'] : (!empty($item['canonical']) ? $item['canonical'] : '');
                    if (!empty($targetUrl)) {
                        $existingRule = $rules['meta'][$targetUrl] ?? [];
                        $incomingTitle = $item['title'] ?? $item['meta_title'] ?? null;
                        $incomingDesc  = $item['description'] ?? $item['meta_description'] ?? null;

                        $rules['meta'][$targetUrl] = [
                            'title'       => $incomingTitle !== null && $incomingTitle !== '' ? $incomingTitle : ($existingRule['title'] ?? ''),
                            'description' => $incomingDesc !== null && $incomingDesc !== '' ? $incomingDesc : ($existingRule['description'] ?? ''),
                            'canonical'   => !empty($item['canonical']) ? $item['canonical'] : ($existingRule['canonical'] ?? $targetUrl),
                            'in_sitemap'  => isset($item['in_sitemap']) ? (bool) $item['in_sitemap'] : ($existingRule['in_sitemap'] ?? true),
                        ];
                        $updatedCount++;
                    }
                }

                $this->seoService->updateRules($rules);
                $response = [
                    'status'  => 'success',
                    'success' => true,
                    'message' => "Successfully updated {$updatedCount} SEO meta rules.",
                    'synced'  => $updatedCount
                ];
                break;

            case 'sync_rules':
                $rules = $data['rules'] ?? [];
                $this->seoService->updateRules($rules);
                $response = ['status' => 'success', 'message' => 'SEO rules synced successfully.'];
                break;

            case 'purge_cache':
                $this->cache->purge();
                $this->events->dispatch('CachePurged');
                $response = ['status' => 'success', 'message' => 'Cache purged successfully.'];
                break;

            default:
                $response = ['status' => 'error', 'message' => 'Unknown action requested.'];
                http_response_code(400);
                break;
        }

        header('Content-Type: application/json');
        echo json_encode($response);
        exit(0);
    }

    /**
     * The web server serves a physical llms.txt / robots.txt from the document root before PHP
     * ever runs, so the SDK's dynamic copy would never be seen. When such a file exists and is
     * writable, write the dashboard content into it (keeping a one-time backup of the original).
     */
    private function syncTextFiles(array $cfg, array $previous, ?array $requested = null): array
    {
        $result = [];
        foreach (['llms' => 'llms.txt', 'robots' => 'robots.txt'] as $key => $file) {
            $path = $this->documentRoot() . '/' . $file;
            // The dashboard sends every field on each save: only touch a file whose settings
            // changed now, so saving llms.txt never rewrites the site's robots.txt.
            $changed = ($cfg[$key . '_enabled'] ?? null) !== ($previous[$key . '_enabled'] ?? null)
                || (string) ($cfg[$key . '_content'] ?? '') !== (string) ($previous[$key . '_content'] ?? '');
            $wanted = $requested !== null ? in_array($file, $requested, true) : ($changed || empty($previous));
            if (!$wanted) {
                $result[$file] = 'unchanged';
                continue;
            }
            if (empty($cfg[$key . '_enabled']) || !isset($cfg[$key . '_content']) || trim((string) $cfg[$key . '_content']) === '') {
                $result[$file] = 'not_enabled';
                continue;
            }
            if ($this->documentRoot() === '' || !file_exists($path)) {
                $result[$file] = 'served_dynamically';
                continue;
            }
            if (!is_writable($path)) {
                $result[$file] = 'static_file_not_writable';
                continue;
            }
            $backup = $path . '.wka-backup';
            if (!file_exists($backup)) {
                @copy($path, $backup);
            }
            $content = rtrim(str_replace("\r\n", "\n", (string) $cfg[$key . '_content'])) . "\n";
            $result[$file] = @file_put_contents($path, $content, LOCK_EX) !== false ? 'static_file_updated' : 'static_file_write_failed';
        }
        return $result;
    }

    private function textFileStatus(): array
    {
        $out = [];
        foreach (['llms.txt', 'robots.txt', 'sitemap.xml'] as $file) {
            $path = $this->documentRoot() . '/' . $file;
            $exists = $this->documentRoot() !== '' && file_exists($path);
            $out[$file] = [
                'static_file' => $exists,
                'writable'    => $exists && is_writable($path),
                'modified_at' => $exists ? gmdate('c', (int) filemtime($path)) : null,
            ];
        }
        return $out;
    }

    private function documentRoot(): string
    {
        return rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
    }

    public function pullLatestRules(): array
    {
        $response = $this->api->get('/v1/sites/' . $this->config->getSiteId() . '/rules');
        if ($response->isSuccess()) {
            $rules = $response->get('rules', []);
            $this->seoService->updateRules($rules);
            return $rules;
        }
        return [];
    }
}
