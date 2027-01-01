<?php

namespace WebKernelAI\SDK\Security;

class Waf
{
    private array $dynamicRules = [];
    private array $bannedIps = [];
    private array $excludedRoutes = [];
    private array $whitelistedIps = [];
    private array $allowedPaths = [];
    private array $blockedPaths = [];

    public function __construct(array $dynamicRules = [], array $bannedIps = [], array $excludedRoutes = [], array $whitelistedIps = [], array $blockedPaths = [])
    {
        $this->dynamicRules   = $dynamicRules;
        $this->bannedIps      = $bannedIps;
        $this->excludedRoutes = $excludedRoutes;
        $this->whitelistedIps = array_map('trim', $whitelistedIps);
        $this->blockedPaths   = $blockedPaths;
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
        $this->whitelistedIps = array_map('trim', $ips);
        return $this;
    }

    /** True for visitors the site owner trusts: no request limit, blocked URLs or attack checks. */
    public function isTrustedIp(string $ip): bool
    {
        return $ip !== '' && WafEngine::ipListed($ip, $this->whitelistedIps);
    }

    /** Apply settings from the dashboard's Firewall tab, on top of the ones in the site's code. */
    public function applySettings(array $settings): self
    {
        $this->bannedIps      = array_merge($this->bannedIps, $settings['blocked_ips'] ?? []);
        $this->whitelistedIps = array_merge($this->whitelistedIps, $settings['allowed_ips'] ?? []);
        $this->allowedPaths   = $settings['allowed_paths'] ?? [];
        $this->blockedPaths   = array_merge($this->blockedPaths, $settings['blocked_paths'] ?? []);
        return $this;
    }

    /**
     * Inspect superglobal arrays, request URI, and IP for threats.
     */
    public function inspectRequest(): array
    {
        $clientIp = RateLimiter::visitorIp();

        // 0. Check IP Whitelist (Immediate bypass)
        if ($this->isTrustedIp($clientIp)) {
            return ['blocked' => false, 'bypassed' => true, 'reason' => 'whitelisted_ip'];
        }

        // 0b. Blocked URLs. Before the exceptions below, so admin pages can be blocked too.
        if (WafEngine::requestBlocked($this->blockedPaths)) {
            return ['blocked' => true, 'type' => 'blocked_path', 'source' => 'URI', 'key' => 'path'];
        }

        // 1. Check Excluded Routes (e.g. /admin, /backend, /administrator, /dashboard)
        $cleanUri = WafEngine::requestPath();
        foreach ($this->excludedRoutes as $route) {
            $trimmedRoute = '/' . trim($route, '/');
            if (strpos($cleanUri, '..') === false && stripos($cleanUri, $trimmedRoute) === 0) {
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
        if (!empty($clientIp) && WafEngine::ipListed($clientIp, $this->bannedIps)) {
            return [
                'blocked' => true,
                'type'    => 'banned_ip',
                'source'  => 'IP',
                'key'     => $clientIp
            ];
        }

        // 4. Exceptions from the dashboard. A blocked IP stays blocked on these paths too.
        if (WafEngine::pathListed($cleanUri, $this->allowedPaths)) {
            return ['blocked' => false, 'bypassed' => true, 'reason' => 'allowed_path'];
        }

        // 5. Check the path, then everything the visitor sent
        $type = WafEngine::match($cleanUri, 'path');
        if ($type !== null) {
            return ['blocked' => true, 'type' => $type, 'source' => 'URI', 'key' => 'path'];
        }
        $payloads = [
            'GET'    => $_GET ?? [],
            'POST'   => $_POST ?? [],
            'COOKIE' => $_COOKIE ?? [],
            'BODY'   => WafEngine::rawBody(),
        ];
        foreach ($payloads as $source => $data) {
            $threat = WafEngine::scan($data) ?? $this->matchDynamicRules($data);
            if ($threat !== null) {
                return [
                    'blocked' => true,
                    'type'    => $threat['type'],
                    'source'  => $source,
                    'key'     => $threat['key'] !== '' ? $threat['key'] : strtolower($source),
                ];
            }
        }

        return ['blocked' => false];
    }

    /** Rules added in code or synced to this site, on top of the shared ones. */
    private function matchDynamicRules($data, string $key = ''): ?array
    {
        if (is_array($data)) {
            foreach ($data as $name => $value) {
                $match = $this->matchDynamicRules($value, $key === '' ? (string) $name : "{$key}.{$name}");
                if ($match !== null) {
                    return $match;
                }
            }
            return null;
        }
        if (is_string($data)) {
            foreach ($this->dynamicRules as $ruleName => $pattern) {
                if (@preg_match($pattern, $data)) {
                    return ['type' => 'dynamic_' . $ruleName, 'key' => $key];
                }
            }
        }
        return null;
    }
}
