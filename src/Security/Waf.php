<?php

namespace WebKernelAI\SDK\Security;

class Waf
{
    private static array $builtinRules = [
        'sqli'      => '/(union\s+select|select\s+.*\s+from|insert\s+into|delete\s+from|drop\s+table|update\s+.*\s+set|alter\s+table|exec\s*\(|benchmark\s*\(|sleep\s*\()/i',
        'xss'       => '/(<script[\s>]|javascript:|onload\s*=|onerror\s*=|document\.cookie|document\.location|<iframe|<object|<embed)/i',
        'traversal' => '/(\.\.\/|\.\.\\\|proc\/self\/environ|etc\/passwd|boot\.ini|win\.ini)/i',
        'rce'       => '/(;\s*(cat|ls|whoami|nc|bash|sh|curl|wget|chmod|python|perl|php)(\s+|$|;)|eval\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|exec\s*\()/i',
        'wp_probe'  => '/(\bxmlrpc\.php\b|\bwp-login\.php\b|\bsetup-config\.php\b|\bwp-admin\/install\.php\b|\bwp-content\/plugins\/)/i',
        'wrappers'  => '/(php:\/\/input|php:\/\/filter|phar:\/\/|data:\/\/|expect:\/\/)/i',
    ];

    private array $dynamicRules = [];
    private array $bannedIps = [];
    private array $excludedRoutes = [];
    private array $whitelistedIps = [];

    public function __construct(array $dynamicRules = [], array $bannedIps = [], array $excludedRoutes = [], array $whitelistedIps = [])
    {
        $this->dynamicRules   = $dynamicRules;
        $this->bannedIps      = $bannedIps;
        $this->excludedRoutes = $excludedRoutes;
        $this->whitelistedIps = $whitelistedIps;
    }

    public function setDynamicRules(array $rules): self
    {
        $this->dynamicRules = $rules;
        return $this;
    }

    public function setBannedIps(array $ips): self
    {
        $this->bannedIps = $ips;
        return $this;
    }

    public function setExcludedRoutes(array $routes): self
    {
        $this->excludedRoutes = $routes;
        return $this;
    }

    public function setWhitelistedIps(array $ips): self
    {
        $this->whitelistedIps = $ips;
        return $this;
    }

    /**
     * Inspect superglobal arrays, request URI, and IP for threats.
     */
    public function inspectRequest(): array
    {
        $clientIp = $_SERVER['REMOTE_ADDR'] ?? '';

        // 0. Check IP Whitelist (Immediate bypass)
        if (!empty($clientIp) && in_array($clientIp, $this->whitelistedIps, true)) {
            return ['blocked' => false, 'bypassed' => true, 'reason' => 'whitelisted_ip'];
        }

        // 1. Check Excluded Routes (e.g. /admin, /backend, /administrator, /dashboard)
        $requestUri = $_SERVER['REQUEST_URI'] ?? '';
        $cleanUri = parse_url($requestUri, PHP_URL_PATH) ?: $requestUri;
        foreach ($this->excludedRoutes as $route) {
            $trimmedRoute = '/' . trim($route, '/');
            if (stripos($cleanUri, $trimmedRoute) === 0) {
                return ['blocked' => false, 'bypassed' => true, 'reason' => 'excluded_route', 'route' => $route];
            }
        }

        // 2. Check Active Admin Session (CodeIgniter & standard PHP sessions)
        if (session_status() === PHP_SESSION_ACTIVE || !empty($_SESSION)) {
            // Only keys that mean "administrator". Generic keys such as user_id or logged_in are
            // set for every signed-in visitor, which turned the firewall off for all of them.
            // Sites with another admin flag can list it in WEBKERNELAI_ADMIN_SESSION_KEYS.
            $adminKeys = ['admin_id', 'is_admin', 'admin_logged_in'];
            $extraKeys = getenv('WEBKERNELAI_ADMIN_SESSION_KEYS');
            if ($extraKeys) {
                $adminKeys = array_merge($adminKeys, array_filter(array_map('trim', explode(',', $extraKeys))));
            }
            foreach ($adminKeys as $key) {
                if (!empty($_SESSION[$key])) {
                    return ['blocked' => false, 'bypassed' => true, 'reason' => 'authenticated_admin_session'];
                }
            }
        }

        // 3. Check IP Blacklist
        if (!empty($clientIp) && in_array($clientIp, $this->bannedIps, true)) {
            return [
                'blocked' => true,
                'type'    => 'banned_ip',
                'source'  => 'IP',
                'key'     => $clientIp
            ];
        }

        // 2. Check Request Payloads
        $payloads = [
            'GET'    => $_GET ?? [],
            'POST'   => $_POST ?? [],
            'COOKIE' => $_COOKIE ?? [],
            'URI'    => $_SERVER['REQUEST_URI'] ?? '',
        ];

        foreach ($payloads as $source => $data) {
            $threat = $this->scanData($data, $source);
            if ($threat !== null) {
                return [
                    'blocked' => true,
                    'type'    => $threat['type'],
                    'source'  => $source,
                    'key'     => $threat['key'],
                ];
            }
        }

        return ['blocked' => false];
    }

    private function scanData($data, string $source, string $parentKey = ''): ?array
    {
        if (is_array($data)) {
            foreach ($data as $key => $value) {
                $fullKey = $parentKey ? "{$parentKey}.{$key}" : $key;
                $match = $this->scanData($value, $source, $fullKey);
                if ($match !== null) {
                    return $match;
                }
            }
            return null;
        }

        if (is_string($data)) {
            // Builtin rules
            foreach (self::$builtinRules as $type => $pattern) {
                if (preg_match($pattern, $data)) {
                    return ['type' => $type, 'key' => $parentKey ?: $source];
                }
            }

            // Dynamic cloud-synced rules
            foreach ($this->dynamicRules as $ruleName => $pattern) {
                if (@preg_match($pattern, $data)) {
                    return ['type' => 'dynamic_' . $ruleName, 'key' => $parentKey ?: $source];
                }
            }
        }

        return null;
    }
}
