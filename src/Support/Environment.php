<?php

namespace WebKernelAI\SDK\Support;

class Environment
{
    public static function getTelemetry(): array
    {
        $phpVersion = PHP_VERSION;
        $eolStatus = 'supported';
        $vulnerable = false;

        if (version_compare($phpVersion, '8.1.0', '<')) {
            $eolStatus = 'eol';
            $vulnerable = true;
        } elseif (version_compare($phpVersion, '8.2.0', '<')) {
            $eolStatus = 'security_only_ended';
            $vulnerable = true;
        } elseif (version_compare($phpVersion, '8.3.0', '<')) {
            $eolStatus = 'security_only';
        }

        return [
            'sdk_version'     => \WebKernelAI\SDK\Http\RequestTelemetry::SDK_VERSION,
            'php_version'     => $phpVersion,
            'php_eol_status'  => $eolStatus,
            'php_vulnerable'  => $vulnerable,
            'sapi'            => php_sapi_name(),
            'os'              => PHP_OS_FAMILY,
            'server'          => $_SERVER['SERVER_SOFTWARE'] ?? 'CLI',
            'framework'       => self::detectFramework(),
            'extensions'      => [
                'curl'    => extension_loaded('curl'),
                'openssl' => extension_loaded('openssl'),
                'json'    => extension_loaded('json'),
                'apcu'    => extension_loaded('apcu'),
            ],
            'memory_limit'    => ini_get('memory_limit'),
        ];
    }

    public static function detectFramework(): string
    {
        if (class_exists('Illuminate\Foundation\Application')) {
            return 'Laravel';
        }
        if (class_exists('Symfony\Component\HttpKernel\Kernel')) {
            return 'Symfony';
        }
        if (defined('BASEPATH')) {
            return 'CodeIgniter';
        }
        if (defined('ABSPATH')) {
            return 'WordPress';
        }
        return 'Raw PHP';
    }
}
