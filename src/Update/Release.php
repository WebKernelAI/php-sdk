<?php

namespace WebKernelAI\SDK\Update;

/**
 * A signed list of the files in one SDK release (release.json). The private key never leaves the
 * person who publishes releases: not the dashboard, not the API. So a stolen site key, or even a
 * hacked dashboard, cannot make a website run code we did not release.
 */
final class Release
{
    public const FILE = 'release.json';

    /** More than one key may be listed while moving to a new one. */
    private const PUBLIC_KEYS = [
        <<<'KEY'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHJrpV4toYt8yplj6XX1btp4d92Dh
sJ2noW5L1XPhekLFvzJ73vhFXZGVck6Emegj3TGYQt/0cVpsbNW1YTj23A==
-----END PUBLIC KEY-----
KEY
        ,
    ];

    private string $version;
    private string $minPhp;
    /** @var array<string, string> path => hash */
    private array $files;

    private function __construct(string $version, string $minPhp, array $files)
    {
        $this->version = $version;
        $this->minPhp  = $minPhp;
        $this->files   = $files;
    }

    /** The release, or null when the text was not signed by us. */
    public static function fromJson(string $json, ?array $publicKeys = null): ?self
    {
        $signed = json_decode($json, true);
        if (!is_array($signed) || !is_string($signed['payload'] ?? null) || !is_string($signed['signature'] ?? null)) {
            return null;
        }
        $signature = base64_decode($signed['signature'], true);
        if (!$signature || !function_exists('openssl_verify') || !self::isSigned($signed['payload'], $signature, $publicKeys ?? self::PUBLIC_KEYS)) {
            return null;
        }

        $payload = json_decode($signed['payload'], true);
        $version = (string) ($payload['version'] ?? '');
        if (($payload['package'] ?? '') !== 'webkernelai/php-sdk' || !preg_match('/^\d+\.\d+\.\d+$/', $version) || empty($payload['files']) || !is_array($payload['files'])) {
            return null;
        }
        foreach ($payload['files'] as $path => $hash) {
            if (!self::isOwnPath((string) $path) || !is_string($hash)) {
                return null;
            }
        }
        return new self($version, (string) ($payload['php'] ?? '7.4'), $payload['files']);
    }

    private static function isSigned(string $payload, string $signature, array $publicKeys): bool
    {
        foreach ($publicKeys as $key) {
            if (openssl_verify($payload, $signature, $key, OPENSSL_ALGO_SHA256) === 1) {
                return true;
            }
        }
        return false;
    }

    /** Only the SDK's own code; never a path that leads out of its folder. */
    public static function isOwnPath(string $path): bool
    {
        return strpos($path, '..') === false
            && preg_match('~^(?:autoload\.php|bootstrap\.php|bin/[A-Za-z0-9_-]+|src/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.php)$~D', $path) === 1;
    }

    /** Line endings don't count: some FTP programs change them while uploading. */
    public static function hash(string $content): string
    {
        return hash('sha256', str_replace("\r\n", "\n", $content));
    }

    public function version(): string
    {
        return $this->version;
    }

    public function minPhp(): string
    {
        return $this->minPhp;
    }

    /** @return array<string, string> */
    public function files(): array
    {
        return $this->files;
    }
}
