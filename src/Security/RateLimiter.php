<?php

namespace WebKernelAI\SDK\Security;

use WebKernelAI\SDK\Cache\CacheManager;

class RateLimiter
{
    private CacheManager $cache;
    private int $maxRequests;
    private int $windowSeconds;

    public function __construct(CacheManager $cache, int $maxRequests = 60, int $windowSeconds = 60)
    {
        $this->cache         = $cache;
        $this->maxRequests   = $maxRequests;
        $this->windowSeconds = $windowSeconds;
    }

    /**
     * Check if client IP exceeded rate limit. Returns rate limit evaluation result.
     */
    public function inspect(): array
    {
        $ip = $this->getClientIp();
        $cacheKey = 'ratelimit_' . md5($ip);

        $now = time();
        $record = $this->cache->get($cacheKey, [
            'count'      => 0,
            'reset_time' => $now + $this->windowSeconds,
            'banned_until' => 0,
        ]);

        // Check if currently banned
        if (isset($record['banned_until']) && $record['banned_until'] > $now) {
            return [
                'blocked'      => true,
                'ip'           => $ip,
                'retry_after'  => $record['banned_until'] - $now,
                'reason'       => 'ip_temporarily_banned',
            ];
        }

        // Reset window if expired
        if ($now > $record['reset_time']) {
            $record = [
                'count'        => 1,
                'reset_time'   => $now + $this->windowSeconds,
                'banned_until' => 0,
            ];
            $this->cache->set($cacheKey, $record, $this->windowSeconds * 2);
            return ['blocked' => false, 'remaining' => $this->maxRequests - 1];
        }

        $record['count']++;

        if ($record['count'] > $this->maxRequests) {
            // Ban IP for 5 minutes (300s) on severe violation
            $banDuration = 300;
            $record['banned_until'] = $now + $banDuration;
            $this->cache->set($cacheKey, $record, $banDuration + 60);

            return [
                'blocked'      => true,
                'ip'           => $ip,
                'retry_after'  => $banDuration,
                'reason'       => 'rate_limit_exceeded',
            ];
        }

        $this->cache->set($cacheKey, $record, $this->windowSeconds * 2);

        return [
            'blocked'   => false,
            'remaining' => max(0, $this->maxRequests - $record['count'])
        ];
    }

    public function getClientIp(): string
    {
        return self::visitorIp();
    }

    /**
     * The visitor's IP. Forwarding headers can be faked, so they only count when the request comes
     * from Cloudflare or from a proxy listed in WEBKERNELAI_TRUSTED_PROXIES (comma-separated IPs or
     * ranges, or "*" when the app is only reachable through the proxy).
     */
    public static function visitorIp(): string
    {
        $trustedEnv = getenv('WEBKERNELAI_TRUSTED_PROXIES') ?: (defined('WEBKERNELAI_TRUSTED_PROXIES') ? (string) constant('WEBKERNELAI_TRUSTED_PROXIES') : '');
        $ip = WafEngine::clientIp(array_filter(array_map('trim', explode(',', (string) $trustedEnv))));
        return $ip !== '' ? $ip : '127.0.0.1';
    }
}
