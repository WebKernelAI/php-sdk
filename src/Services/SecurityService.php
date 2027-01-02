<?php

namespace WebKernelAI\SDK\Services;

use WebKernelAI\SDK\Config;
use WebKernelAI\SDK\Cache\CacheManager;
use WebKernelAI\SDK\Security\Waf;
use WebKernelAI\SDK\Security\WafEngine;
use WebKernelAI\SDK\Security\Headers;
use WebKernelAI\SDK\Security\UploadGuard;
use WebKernelAI\SDK\Security\FolderBlock;
use WebKernelAI\SDK\Security\IntegrityEngine;
use WebKernelAI\SDK\Security\MalwareScanner;
use WebKernelAI\SDK\Security\RateLimiter;
use WebKernelAI\SDK\Http\TelemetryQueue;
use WebKernelAI\SDK\Http\RequestTelemetry;
use WebKernelAI\SDK\Engine\SeoEngine;
use WebKernelAI\SDK\Events\EventDispatcher;

class SecurityService
{
    private Config $config;
    private CacheManager $cache;
    private EventDispatcher $events;
    private Waf $waf;
    private array $firewall;
    private RateLimiter $rateLimiter;
    private TelemetryQueue $telemetry;
    private RequestTelemetry $requestTelemetry;
    private string $outcome = 'ALLOWED';
    private array $outcomeExtra = [];

    public function __construct(Config $config, CacheManager $cache, EventDispatcher $events)
    {
        $this->config      = $config;
        $this->cache       = $cache;
        $this->events      = $events;
        $this->rateLimiter = new RateLimiter($this->cache, $config->getRateLimitMaxRequests(), $config->getRateLimitWindow());
        $this->telemetry   = new TelemetryQueue($config, $this->cache);
        $this->requestTelemetry = new RequestTelemetry($config, $this->cache);

        // Load dynamic rules & banned IPs from local cache
        $dynamicRules   = $this->cache->get('dynamic_waf_rules', []);
        $bannedIps      = $this->cache->get('banned_ips', []);
        $excludedRoutes = $config->getExcludedRoutes();
        $whitelistedIps = $config->getWhitelistedIps();
        $this->firewall = self::firewallSettings($this->cache);
        $this->waf      = (new Waf($dynamicRules, $bannedIps, $excludedRoutes, $whitelistedIps, $config->getBlockedPaths()))->applySettings($this->firewall);

        // Register async shutdown flush for telemetry
        register_shutdown_function([$this->telemetry, 'flushAsync']);
    }

    /**
     * Robots/llms settings pushed from the dashboard. The text-controls action keeps them in
     * 'control_config'; older SDKs kept them in the SEO rules' config, read as a fallback.
     */
    public static function textControls(CacheManager $cache): array
    {
        $controlCfg = $cache->get('control_config', []);
        $cfg = is_array($controlCfg['config'] ?? null) ? $controlCfg['config'] : [];
        $seoRules = $cache->get(SeoEngine::CACHE_KEY, []);
        $legacy = is_array($seoRules['config'] ?? null) ? $seoRules['config'] : [];
        foreach (['robots_enabled', 'robots_content', 'llms_enabled', 'llms_content'] as $k) {
            if (!array_key_exists($k, $cfg) && array_key_exists($k, $legacy)) {
                $cfg[$k] = $legacy[$k];
            }
        }
        return $cfg;
    }

    /** Settings from the dashboard's Firewall tab: mode, blocked_ips, allowed_ips, allowed_paths, blocked_paths. */
    public static function firewallSettings(CacheManager $cache): array
    {
        return WafEngine::cleanSettings($cache->get('firewall_settings', []));
    }

    public function recordRequestTelemetry(): void
    {
        try {
            $this->requestTelemetry->record($this->outcome, $this->outcomeExtra);
        } catch (\Throwable $e) {
            // Telemetry must never break the site.
        }
    }

    public function boot(): self
    {
        // One telemetry entry per request, written after the response (also after exit()).
        register_shutdown_function([$this, 'recordRequestTelemetry']);

        // 1. Enforce HTTP Security Headers
        if ($this->config->isHeadersEnabled()) {
            Headers::inject();
        }

        // 1b. Serve dynamic llms.txt / robots.txt if enabled in dashboard control_config
        $reqPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
        if ($reqPath === '/llms.txt' || $reqPath === '/robots.txt') {
            $cfg = self::textControls($this->cache);
            if ($reqPath === '/llms.txt' && !empty($cfg['llms_enabled']) && !empty($cfg['llms_content'])) {
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: public, max-age=300');
                echo (string) $cfg['llms_content'];
                exit(0);
            }
            if ($reqPath === '/robots.txt' && !empty($cfg['robots_enabled']) && !empty($cfg['robots_content'])) {
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: public, max-age=300');
                echo (string) $cfg['robots_content'];
                exit(0);
            }
        }

        // 2. IP Rate Limiting & Anti-Brute-Force Shield
        if ($this->config->isRateLimiterEnabled() && !$this->waf->isTrustedIp(RateLimiter::visitorIp())) {
            $rateCheck = $this->rateLimiter->inspect();
            if ($rateCheck['blocked']) {
                $this->events->dispatch('RateLimitExceeded', $rateCheck);
                $this->telemetry->record('RATE_LIMIT_BLOCKED', $rateCheck);
                $this->outcome = 'RATE_LIMITED';
                $this->outcomeExtra = ['threat_category' => 'rate_limit', 'severity' => 'medium', 'mitigation_action' => 'throttle', 'block_reason' => 'Rate limit exceeded'];

                http_response_code(429);
                header('Retry-After: ' . ($rateCheck['retry_after'] ?? 60));
                header('Content-Type: application/json');
                echo json_encode([
                    'error'       => 'Too Many Requests',
                    'message'     => 'Rate limit exceeded. Access temporarily throttled.',
                    'retry_after' => $rateCheck['retry_after'] ?? 60
                ]);
                exit(0);
            }
        }

        // 3. Scan $_FILES Upload Guard
        if ($this->config->isUploadGuardEnabled()) {
            $uploadThreat = UploadGuard::inspect();
            if ($uploadThreat !== null) {
                $this->events->dispatch('UploadBlocked', $uploadThreat);
                $this->telemetry->record('UPLOAD_THREAT_BLOCKED', $uploadThreat);
                $this->outcome = 'BLOCKED';
                $this->outcomeExtra = ['threat_category' => 'malicious_upload', 'severity' => 'high', 'mitigation_action' => 'block', 'block_reason' => (string) ($uploadThreat['reason'] ?? 'dangerous_payload')];

                http_response_code(403);
                header('Content-Type: application/json');
                echo json_encode([
                    'error'   => 'Forbidden',
                    'message' => 'Upload blocked by WebKernelAI Upload Guard.',
                    'reason'  => $uploadThreat['reason'] ?? 'dangerous_payload'
                ]);
                exit(0);
            }
        }

        // 4. Inspect WAF Rules (Builtin + Dynamic Cloud Signatures)
        if ($this->config->isWafEnabled() && $this->firewall['mode'] !== 'off') {
            $wafResult = $this->waf->inspectRequest();
            // Chosen by the owner, not a detected attack: blocked in monitor mode too, and no alert email.
            $ownRule = in_array($wafResult['type'] ?? '', ['banned_ip', 'blocked_path'], true);
            if ($wafResult['blocked'] && $this->firewall['mode'] === 'monitor' && !$ownRule) {
                // Monitor only: report the attack, but let the request through.
                $this->outcome = 'FLAGGED';
                $this->outcomeExtra = ['threat_category' => strtolower((string) $wafResult['type']), 'severity' => 'medium', 'mitigation_action' => 'monitor', 'block_reason' => 'Found in: ' . $wafResult['key']];
            } elseif ($wafResult['blocked']) {
                $this->events->dispatch('ThreatBlocked', $wafResult);
                if (!$ownRule) {
                    $this->telemetry->record('WAF_THREAT_BLOCKED', $wafResult);
                }
                $this->outcome = 'BLOCKED';
                $this->outcomeExtra = ['threat_category' => strtolower((string) ($wafResult['type'] ?? 'waf')), 'severity' => 'high', 'mitigation_action' => 'block', 'block_reason' => ['banned_ip' => 'Blocked IP', 'blocked_path' => 'Blocked URL'][$wafResult['type']] ?? 'Found in: ' . $wafResult['key']];

                http_response_code(403);
                header('Content-Type: application/json');
                echo json_encode([
                    'error'   => 'Forbidden',
                    'message' => 'Request blocked by WebKernelAI WAF Firewall.',
                    'type'    => $wafResult['type']
                ]);
                exit(0);
            }
        }

        // 5. Deep File Malware & Suspicious Directory Scanner (Non-destructive Alerting, throttled to 5 min)
        $lastRunKey = 'integrity_last_run_' . $this->config->getSiteKey();
        if ($this->config->isIntegrityEnabled() && !$this->cache->get($lastRunKey)) {
            $this->cache->set($lastRunKey, time(), 300);
            $rootDir = $this->config->getRootDir();
            if (!empty($rootDir) && is_dir($rootDir)) {
                $integrityResult = IntegrityEngine::inspect(
                    $rootDir,
                    $this->config->getAllowedDirs()
                );

                if (!empty($integrityResult['flagged'])) {
                    if ($this->config->isSpamFolderBlockEnabled()) {
                        foreach ($integrityResult['flagged'] as &$found) {
                            if (!empty($found['certain'])) {
                                $found['closed'] = FolderBlock::close($rootDir, $found['directory'], $this->config->getPairingSecret()) === 'closed';
                            }
                        }
                        unset($found);
                    }
                    $this->events->dispatch('MalwareDetected', $integrityResult);
                    $hasSeoSpam = false;
                    $isCritical = false;
                    $paths = [];
                    foreach ($integrityResult['flagged'] as $item) {
                        if (($item['type'] ?? '') === 'SUSPICIOUS_SEO_SPAM_DIRECTORY') {
                            $hasSeoSpam = true;
                        }
                        foreach ($item['threats_details'] ?? [] as $threat) {
                            $isCritical = $isCritical || ($threat['severity'] ?? '') === 'CRITICAL';
                        }
                        $paths[] = $item['directory'] ?? $item['file'] ?? '';
                    }

                    $this->telemetry->record($hasSeoSpam ? 'SEO_SPAM_DETECTED' : 'MALWARE_SUSPICIOUS_FILE_ALERT', [
                        'summary' => 'Suspicious files or directories detected in root inspection',
                        'path'    => implode(', ', array_filter($paths)),
                        'severity' => $isCritical ? 'critical' : 'medium',
                        'site_root' => realpath($rootDir) ?: $rootDir,
                        'flagged' => $integrityResult['flagged'],
                    ]);
                }

                IntegrityEngine::protectCoreFiles($rootDir);
            }
        }

        return $this;
    }

    public function runIntegrityCheck(): array
    {
        return IntegrityEngine::inspect(
            $this->config->getRootDir(),
            $this->config->getAllowedDirs()
        );
    }

    public function scanFile(string $filePath): ?array
    {
        return MalwareScanner::scanFile($filePath);
    }

    public function scanDirectory(string $dirPath, int $maxDepth = 3): array
    {
        return MalwareScanner::scanDirectory($dirPath, $maxDepth);
    }

    public function telemetry(): TelemetryQueue
    {
        return $this->telemetry;
    }

    public function rateLimiter(): RateLimiter
    {
        return $this->rateLimiter;
    }

    public function waf(): Waf
    {
        return $this->waf;
    }
}
