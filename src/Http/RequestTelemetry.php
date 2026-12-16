<?php

namespace WebKernelAI\SDK\Http;

use WebKernelAI\SDK\Config;
use WebKernelAI\SDK\Cache\CacheManager;

/**
 * Per-request WAF telemetry for the dashboard's "Cloud WAF & Zero-Trust Attack Shield" panel.
 *
 * Buffers one entry per request in the file cache and sends batches, HMAC-signed, to
 * /api/v1/security/telemetry/ingest (the same endpoint the WordPress plugin and Next.js SDK use).
 * A batch goes out when a request is blocked, when the buffer is full, or when the oldest entry
 * is older than FLUSH_INTERVAL, so a quiet site still reports in about once a minute.
 */
class RequestTelemetry
{
    private const BUFFER_KEY      = 'req_telemetry_buffer';
    private const MAX_BUFFER      = 100;
    private const FLUSH_THRESHOLD = 20;
    private const FLUSH_INTERVAL  = 60;
    private const INGEST_PATH     = '/api/v1/security/telemetry/ingest';
    public const SDK_VERSION      = '1.2.0';

    private Config $config;
    private CacheManager $cache;
    private float $startedAt;

    public function __construct(Config $config, CacheManager $cache)
    {
        $this->config    = $config;
        $this->cache     = $cache;
        $this->startedAt = isset($_SERVER['REQUEST_TIME_FLOAT']) ? (float) $_SERVER['REQUEST_TIME_FLOAT'] : microtime(true);
    }

    public function record(string $outcome, array $extra = []): void
    {
        if (PHP_SAPI === 'cli' || !$this->config->isTelemetryEnabled() || !$this->config->isValid()) {
            return;
        }

        $uri  = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        $path = parse_url($uri, PHP_URL_PATH) ?: '/';
        // The dashboard's own calls to the SDK are not site traffic.
        if (strpos($path, $this->config->getApiEndpoint()) === 0) {
            return;
        }

        $queryNames = [];
        $query = parse_url($uri, PHP_URL_QUERY);
        if (is_string($query) && $query !== '') {
            parse_str($query, $q);
            $queryNames = array_slice(array_map('strval', array_keys($q)), 0, 30);
        }

        $status = function_exists('http_response_code') ? http_response_code() : null;
        $outcome = strtoupper($outcome);

        $entry = [
            'request_id'        => 'req_' . bin2hex(random_bytes(8)),
            'timestamp'         => gmdate('c'),
            'method'            => strtoupper(substr((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'), 0, 16)),
            'host'              => substr((string) ($_SERVER['HTTP_HOST'] ?? ''), 0, 255),
            'path'              => substr($path, 0, 1024),
            'query_param_names' => $queryNames,
            'protocol'          => (string) ($_SERVER['SERVER_PROTOCOL'] ?? ''),
            'client_ip'         => $this->clientIp(),
            'country'           => isset($_SERVER['HTTP_CF_IPCOUNTRY']) ? substr((string) $_SERVER['HTTP_CF_IPCOUNTRY'], 0, 8) : null,
            'user_agent'        => substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 512),
            'referer'           => isset($_SERVER['HTTP_REFERER']) ? substr((string) $_SERVER['HTTP_REFERER'], 0, 512) : null,
            'response_status'   => is_int($status) ? $status : null,
            'duration_ms'       => (int) round((microtime(true) - $this->startedAt) * 1000),
            'bot_classification'=> $extra['bot_classification'] ?? $this->classifyBot(),
            'outcome'           => $outcome,
            'threat_category'   => $extra['threat_category'] ?? null,
            'severity'          => $extra['severity'] ?? null,
            'mitigation_action' => $extra['mitigation_action'] ?? null,
            'block_reason'      => isset($extra['block_reason']) ? substr((string) $extra['block_reason'], 0, 255) : null,
            'sdk_version'       => self::SDK_VERSION,
        ];

        $buffer = $this->cache->get(self::BUFFER_KEY, []);
        if (!is_array($buffer)) {
            $buffer = [];
        }
        $buffer[] = $entry;
        if (count($buffer) > self::MAX_BUFFER) {
            $buffer = array_slice($buffer, -self::MAX_BUFFER);
        }

        $oldest = strtotime((string) ($buffer[0]['timestamp'] ?? 'now')) ?: time();
        $urgent = in_array($outcome, ['BLOCKED', 'RATE_LIMITED', 'FLAGGED'], true);
        if ($urgent || count($buffer) >= self::FLUSH_THRESHOLD || (time() - $oldest) >= self::FLUSH_INTERVAL) {
            $this->cache->delete(self::BUFFER_KEY);
            $this->send($buffer);
        } else {
            $this->cache->set(self::BUFFER_KEY, $buffer, 3600);
        }
    }

    private function send(array $requests): void
    {
        $body = json_encode(['requests' => array_values($requests)], JSON_UNESCAPED_SLASHES);
        if ($body === false) {
            return;
        }
        $secret    = $this->config->getPairingSecret();
        $key       = (strlen($secret) === 128 && ctype_xdigit($secret)) ? hex2bin($secret) : $secret;
        $timestamp = (string) time();
        $nonce     = bin2hex(random_bytes(8));
        $canonical = "POST\n" . self::INGEST_PATH . "\n{$timestamp}\n{$nonce}\n" . hash('sha256', $body);
        $signature = hash_hmac('sha256', $canonical, $key);

        $headers = [
            'Content-Type: application/json',
            'X-WebKernelAI-Site-ID: ' . $this->config->getSiteId(),
            'X-WebKernelAI-Timestamp: ' . $timestamp,
            'X-WebKernelAI-Nonce: ' . $nonce,
            'X-WebKernelAI-Signature: ' . $signature,
            'X-WebKernelAI-Integration: php_sdk',
        ];
        $url = $this->config->getApiBaseUrl() . self::INGEST_PATH;

        // Let the visitor's response finish first where the server supports it.
        if (function_exists('fastcgi_finish_request')) {
            @fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            @litespeed_finish_request();
        }

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
            curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
            curl_setopt($ch, CURLOPT_CONNECTTIMEOUT_MS, 1500);
            curl_setopt($ch, CURLOPT_TIMEOUT_MS, 3000);
            curl_setopt($ch, CURLOPT_NOSIGNAL, 1);
            @curl_exec($ch);
            @curl_close($ch);
            return;
        }

        @file_get_contents($url, false, stream_context_create(['http' => [
            'method'        => 'POST',
            'header'        => implode("\r\n", $headers),
            'content'       => $body,
            'timeout'       => 3,
            'ignore_errors' => true,
        ]]));
    }

    private function clientIp(): string
    {
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'REMOTE_ADDR'] as $k) {
            if (!empty($_SERVER[$k]) && filter_var($_SERVER[$k], FILTER_VALIDATE_IP)) {
                return (string) $_SERVER[$k];
            }
        }
        return '';
    }

    private function classifyBot(): ?string
    {
        $ua = strtolower((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''));
        if ($ua === '') {
            return 'suspicious';
        }
        if (preg_match('/sqlmap|nikto|nmap|masscan|zgrab|wpscan|acunetix|nessus|dirbuster|gobuster|nuclei/', $ua)) {
            return 'malicious';
        }
        if (preg_match('/googlebot|bingbot|duckduckbot|yandex|baiduspider|applebot|gptbot|claudebot|perplexity/', $ua)) {
            return 'verified';
        }
        if (preg_match('/bot|crawl|spider|curl|wget|python-requests|httpclient|go-http/', $ua)) {
            return 'unverified';
        }
        return null;
    }
}
