<?php

namespace WebKernelAI\SDK\Http;

use WebKernelAI\SDK\Config;
use WebKernelAI\SDK\Cache\CacheManager;

class TelemetryQueue
{
    private Config $config;
    private CacheManager $cache;
    private string $queueKey;
    private string $pauseKey;
    private const RETRY_AFTER = 60;

    public function __construct(Config $config, CacheManager $cache)
    {
        $this->config = $config;
        $this->cache  = $cache;
        $this->queueKey = 'telemetry_queue_' . $config->getSiteKey();
        $this->pauseKey = 'telemetry_pause_' . $config->getSiteKey();
    }

    /**
     * Enqueue a security event for telemetry.
     */
    public function record(string $eventType, array $data = []): void
    {
        if (!$this->config->isTelemetryEnabled()) {
            return;
        }

        $event = [
            'id'         => uniqid('evt_', true),
            'site_id'    => $this->config->getSiteId(),
            'event_type' => $eventType,
            'timestamp'  => time(),
            'client_ip'  => \WebKernelAI\SDK\Security\RateLimiter::visitorIp(),
            'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
            'uri'        => $_SERVER['REQUEST_URI'] ?? '/',
            'data'       => $data,
        ];

        $queue = $this->getQueue();
        $queue[] = $event;

        // Keep queue capped to 100 items max to prevent excessive file size
        if (count($queue) > 100) {
            $queue = array_slice($queue, -100);
        }

        $this->cache->set($this->queueKey, $queue, 86400);
    }

    /**
     * Asynchronously flush queued events to the central API without delaying the user's page response.
     */
    public function flushAsync(): bool
    {
        if (!$this->config->isTelemetryEnabled() || !$this->config->isValid()) {
            return false;
        }

        // The API did not answer a moment ago: don't make every visitor's request wait for it.
        if ($this->cache->get($this->pauseKey)) {
            return false;
        }

        $queue = $this->getQueue();
        if (empty($queue)) {
            return true;
        }

        // Taken off the queue so another request does not send them too; whatever is not delivered goes back below.
        $this->cache->delete($this->queueKey);

        // If fastcgi is available, close HTTP response first so user doesn't wait
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        }

        // Send signed telemetry beacons to the cloud telemetry-beacon endpoint
        $beaconPath = '/api/dashboard/wordpress/telemetry-beacon';
        $url        = $this->config->getApiBaseUrl() . $beaconPath;
        $secret     = $this->config->getPairingSecret();
        $secretKey  = (strlen($secret) === 128 && ctype_xdigit($secret)) ? hex2bin($secret) : $secret;

        foreach (array_values($queue) as $i => $event) {
            $rawType   = strtoupper((string) ($event['event_type'] ?? 'UNKNOWN'));
            $eventType = match ($rawType) {
                'MALWARE_SUSPICIOUS_FILE_ALERT' => 'malware_detected',
                'SEO_SPAM_DETECTED'             => 'seo_spam_detected',
                'RATE_LIMIT_BLOCKED'            => 'brute_force_lockout',
                default                         => strtolower($rawType),
            };

            $payload = json_encode([
                'event_type' => $eventType,
                'severity'   => $event['data']['severity'] ?? 'high',
                'details'    => $event['data'] ?? [],
                'client_ip'  => $event['client_ip'] ?? null,
                'uri'        => $event['uri'] ?? null,
                'timestamp'  => $event['timestamp'] ?? time(),
            ], JSON_INVALID_UTF8_SUBSTITUTE);
            if ($payload === false) {
                continue;
            }

            $timestamp = (string) time();
            $nonce     = bin2hex(random_bytes(8));
            $bodyHash  = hash('sha256', $payload);
            $canonical = "POST\n{$beaconPath}\n{$timestamp}\n{$nonce}\n{$bodyHash}";
            $signature = hash_hmac('sha256', $canonical, $secretKey);

            $ch = curl_init($url);
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
            curl_setopt($ch, CURLOPT_HTTPHEADER, [
                'Content-Type: application/json',
                'x-webkernelai-site-id: ' . $this->config->getSiteId(),
                'x-webkernelai-timestamp: ' . $timestamp,
                'x-webkernelai-nonce: ' . $nonce,
                'x-webkernelai-signature: ' . $signature,
            ]);
            curl_setopt($ch, CURLOPT_CONNECTTIMEOUT_MS, 1500);
            curl_setopt($ch, CURLOPT_TIMEOUT_MS, 5000);
            curl_setopt($ch, CURLOPT_NOSIGNAL, 1);
            @curl_exec($ch);
            $status    = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $connected = curl_errno($ch) === 0;
            @curl_close($ch);

            // No answer, or the API is in trouble: keep this event and the rest, and try again in a minute.
            // Other answers (a wrong key, a bad request) would be the same next time, so those are dropped.
            if (!$connected || $status >= 500 || $status === 429) {
                $unsent = array_merge(array_slice(array_values($queue), $i), $this->getQueue());
                $this->cache->set($this->queueKey, array_slice($unsent, -100), 86400);
                $this->cache->set($this->pauseKey, 1, self::RETRY_AFTER);
                return false;
            }
        }

        return true;
    }

    public function getQueue(): array
    {
        $queue = $this->cache->get($this->queueKey, []);
        return is_array($queue) ? $queue : [];
    }
}
