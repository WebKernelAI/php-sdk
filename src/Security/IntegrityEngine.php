<?php

namespace WebKernelAI\SDK\Security;

class IntegrityEngine
{
    /**
     * Standard framework and CMS directory whitelist.
     */
    private static array $defaultAllowedDirs = [
        'application',
        'system',
        'app',
        'bootstrap',
        'config',
        'database',
        'public',
        'resources',
        'routes',
        'storage',
        'vendor',
        'assets',
        'uploads',
        'css',
        'js',
        'images',
        'img',
        'includes',
        'admin',
        '.well-known',
        'wp-admin',
        'wp-content',
        'wp-includes',
        'backend',
        'cgi-bin',
        'webkernelai-php-sdk'
    ];

    /**
     * Scan root directory for unrecognized folders and deeply scan files inside for malware or suspicious cloaking patterns.
     * Zero destructive or blocking actions are performed — all findings are classified and returned for alerting.
     *
     * @param string $rootDir Web root directory
     * @param array $allowedDirs Custom whitelist
     * @return array Returns structured report of flagged suspicious/malicious directories and files
     */
    public static function inspect(string $rootDir, array $allowedDirs = []): array
    {
        if (empty($rootDir) || !is_dir($rootDir)) {
            return [
                'success' => false,
                'flagged' => [],
                'error'   => 'Root directory does not exist or cannot be accessed.'
            ];
        }

        $realRoot = realpath($rootDir);
        if ($realRoot === false) {
            return [
                'success' => false,
                'flagged' => [],
                'error'   => 'Unable to resolve root directory.'
            ];
        }

        $whitelist = array_unique(array_map('strtolower', array_merge(self::$defaultAllowedDirs, $allowedDirs)));
        $flagged = [];

        $items = @scandir($realRoot);
        if (!$items) {
            return [
                'success' => false,
                'flagged' => [],
                'error'   => 'Unable to read root directory.'
            ];
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..' || strpos($item, '.') === 0) {
                continue;
            }

            $fullPath = $realRoot . DIRECTORY_SEPARATOR . $item;
            $realItem = realpath($fullPath);
            if ($realItem === false || strpos($realItem, $realRoot . DIRECTORY_SEPARATOR) !== 0) {
                continue; // Strict per-site boundary: never follow symlinks or paths outside rootDir
            }

            // 1. If it's a directory
            if (is_dir($fullPath)) {
                $dirLower = strtolower($item);

                // Static asset folders (css, js, images, uploads) must NEVER contain executable PHP scripts
                $staticAssetDirs = ['css', 'js', 'images', 'img', 'assets', 'uploads'];
                if (in_array($dirLower, $staticAssetDirs, true)) {
                    $assetThreats = MalwareScanner::scanDirectory($fullPath, 2, 50);
                    // Also flag any PHP files in static asset directories regardless of content
                    $phpFilesInAsset = @glob($fullPath . '/*.php') ?: [];
                    if (!empty($phpFilesInAsset) || !empty($assetThreats)) {
                        $flagged[] = [
                            'type'            => 'ROGUE_EXECUTABLE_IN_ASSET_DIR',
                            'directory'       => $item,
                            'path'            => $fullPath,
                            'threat_count'    => count($assetThreats) + count($phpFilesInAsset),
                            'threats_details' => array_merge($assetThreats, array_map(function($f) {
                                return [
                                    'status'      => 'SUSPICIOUS',
                                    'severity'    => 'CRITICAL',
                                    'signature'   => 'php_in_static_asset_directory',
                                    'description' => 'Executable PHP script found inside static asset directory (' . basename($f) . ')',
                                    'file_path'   => $f,
                                ];
                            }, $phpFilesInAsset)),
                            'status'          => 'MALICIOUS',
                        ];
                    }
                    continue;
                }

                // If other folder is in whitelist, skip
                if (in_array($dirLower, $whitelist, true)) {
                    continue;
                }

                // If it's another legitimate full website (Addon domain / WordPress / Laravel), skip
                if (self::isLegitimateWebsite($fullPath)) {
                    continue;
                }

                // Deeply scan files inside this unrecognized directory for malware/cloaking
                $dirThreats = MalwareScanner::scanDirectory($fullPath, 2, 50);
                $names = array_map('strtolower', @scandir($fullPath) ?: []);
                $isDoorway = (in_array('index.html', $names, true) || in_array('index.htm', $names, true)) && in_array('sitemap.xml', $names, true);
                $isJapanese = false;
                $isGambling = false;
                foreach (['index.html', 'index.htm', 'index.php'] as $page) {
                    $isJapanese = $isJapanese || MalwareScanner::isJapaneseSpamPage($fullPath . DIRECTORY_SEPARATOR . $page);
                    $isGambling = $isGambling || MalwareScanner::isGamblingSpamPage($fullPath . DIRECTORY_SEPARATOR . $page);
                }

                if ($isDoorway || $isJapanese || $isGambling) {
                    // The usual SEO-spam hack: a new folder with its own page and sitemap, the rest of the site untouched.
                    array_unshift($dirThreats, [
                        'status'      => $isJapanese ? 'MALICIOUS' : 'SUSPICIOUS',
                        'severity'    => 'CRITICAL',
                        'signature'   => $isJapanese ? 'japanese_keyword_hack' : ($isGambling ? 'gambling_doorway_spam' : 'unrecognized_root_spam_directory'),
                        'description' => $isJapanese
                            ? 'Unknown folder with a Japanese shop page (Japanese keyword hack)'
                            : ($isGambling
                                ? 'Unknown folder with an online gambling page (SEO spam hack)'
                                : 'Unrecognized root directory containing SEO spam doorway files (index.html + sitemap.xml)'),
                        'file_path'   => $fullPath,
                    ]);
                    $flagged[] = [
                        'type'            => 'SUSPICIOUS_SEO_SPAM_DIRECTORY',
                        // Sure enough to close the folder: its own page and sitemap, and spam text.
                        'certain'         => $isDoorway && ($isJapanese || $isGambling),
                        'directory'       => $item,
                        'path'            => $fullPath,
                        'threat_count'    => count($dirThreats),
                        'threats_details' => $dirThreats,
                        'status'          => $isJapanese ? 'MALICIOUS' : 'SUSPICIOUS',
                    ];
                } elseif (!empty($dirThreats)) {
                    $flagged[] = [
                        'type'            => 'SUSPICIOUS_DIRECTORY_MALWARE',
                        'directory'       => $item,
                        'path'            => $fullPath,
                        'threat_count'    => count($dirThreats),
                        'threats_details' => $dirThreats,
                        'status'          => 'SUSPICIOUS',
                    ];
                } else {
                    // A folder with nothing but an entry file: worth listing in the dashboard, often harmless.
                    $fileList = array_diff(@scandir($fullPath) ?: [], ['.', '..']);
                    $hasIndexHtml = in_array('index.html', $fileList, true);
                    $hasSitemap   = in_array('sitemap.xml', $fileList, true);
                    $hasIndexPhp  = in_array('index.php', $fileList, true);
                    if (count($fileList) <= 3 && ($hasIndexPhp || $hasSitemap || $hasIndexHtml)) {
                        $flagged[] = [
                            'type'            => 'UNKNOWN_DIRECTORY',
                            'directory'       => $item,
                            'path'            => $fullPath,
                            'threat_count'    => 1,
                            'threats_details' => [
                                [
                                    'status'      => 'SUSPICIOUS',
                                    'severity'    => 'WARNING',
                                    'signature'   => 'unrecognized_root_directory',
                                    'description' => 'Unrecognized root directory containing only entry files',
                                    'file_path'   => $fullPath,
                                ]
                            ],
                            'status'          => 'SUSPICIOUS',
                        ];
                    }
                }
            } elseif (is_file($fullPath)) {
                // 2. If it's a standalone file in root, scan it directly
                $ext = strtolower(pathinfo($fullPath, PATHINFO_EXTENSION));
                if (in_array($ext, ['php', 'phtml', 'html', 'js', 'xml', 'ico', 'txt', ''])) {
                    $fileThreat = MalwareScanner::scanFile($fullPath);
                    if ($fileThreat !== null) {
                        $flagged[] = [
                            'type'            => 'SUSPICIOUS_ROOT_FILE',
                            'file'            => $item,
                            'path'            => $fullPath,
                            'threat_count'    => 1,
                            'threats_details' => [$fileThreat],
                            'status'          => $fileThreat['status'],
                        ];
                    }
                }
            }
        }

        return [
            'success' => true,
            'flagged' => $flagged,
        ];
    }

    /**
     * Backward-compatible alias for inspect().
     */
    public static function enforce(string $rootDir, array $allowedDirs = [], string $action = 'alert_only'): array
    {
        return self::inspect($rootDir, $allowedDirs);
    }

    /**
     * Safety Check: Identifies if a folder is another full website (Addon domain, WordPress, Laravel, CI, etc.)
     */
    private static function isLegitimateWebsite(string $dir): bool
    {
        $siteIndicators = [
            'wp-config.php',
            'artisan',
            'composer.json',
            'application',
            'system',
            'wp-content',
            'wp-includes',
            'app',
            '.git'
        ];

        foreach ($siteIndicators as $indicator) {
            if (file_exists($dir . DIRECTORY_SEPARATOR . $indicator)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Ensure critical files (.htaccess) have safe non-world-writable permissions (0644).
     * Never sets 0444 on index.php as that breaks PHP-FPM/suEXEC on many hosts.
     */
    public static function protectCoreFiles(string $rootDir): array
    {
        $protected = [];
        $filesToCheck = ['.htaccess'];

        foreach ($filesToCheck as $file) {
            $filePath = $rootDir . DIRECTORY_SEPARATOR . $file;
            if (file_exists($filePath)) {
                $currentPerms = fileperms($filePath) & 0777;
                if (($currentPerms & 0022) !== 0) {
                    if (@chmod($filePath, 0644)) {
                        $protected[] = $file;
                    }
                }
            }
        }

        return $protected;
    }
}
