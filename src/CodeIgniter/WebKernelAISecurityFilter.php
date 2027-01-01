<?php

namespace WebKernelAI\SDK\CodeIgniter;

use WebKernelAI\SDK\Client;
use WebKernelAI\SDK\ConfigBuilder;

// CodeIgniter 4 refuses a filter that doesn't implement its interface; CodeIgniter 3 has none.
if (interface_exists('CodeIgniter\Filters\FilterInterface')) {
    class_alias('CodeIgniter\Filters\FilterInterface', 'WebKernelAI\SDK\CodeIgniter\BaseFilter');
} else {
    interface BaseFilter
    {
    }
}

class WebKernelAISecurityFilter implements BaseFilter
{
    private static ?Client $client = null;

    private static function getClient(): Client
    {
        if (self::$client === null) {
            $siteId         = self::setting('site_id');
            $pairingSecret  = self::setting('pairing_secret');
            $excludedRoutes = self::listSetting('excluded_routes') ?: ['/admin', '/backend', '/administrator', '/dashboard'];
            $whitelistedIps = self::listSetting('whitelisted_ips');
            $blockedPaths   = self::listSetting('blocked_paths');

            $config = ConfigBuilder::make()
                ->siteId((string) $siteId)
                ->pairingSecret((string) $pairingSecret)
                ->excludedRoutes($excludedRoutes)
                ->whitelistedIps($whitelistedIps)
                ->blockedPaths($blockedPaths)
                ->cacheDir(defined('WRITEPATH') ? WRITEPATH . 'cache/webkernelai' : sys_get_temp_dir() . '/webkernelai_cache')
                ->build();

            self::$client = new Client($config);
        }

        return self::$client;
    }

    /**
     * "site_id" is read from WEBKERNELAI_SITE_ID (.env or the server), then from
     * $config['webkernelai_site_id'], which only CodeIgniter 3 has.
     *
     * @return mixed
     */
    private static function setting(string $name)
    {
        $env = getenv('WEBKERNELAI_' . strtoupper($name));
        if ($env !== false && $env !== '') {
            return $env;
        }
        return function_exists('config_item') ? config_item('webkernelai_' . $name) : null;
    }

    private static function listSetting(string $name): array
    {
        $value = self::setting($name) ?: [];
        return is_array($value) ? $value : array_filter(array_map('trim', explode(',', (string) $value)));
    }

    /**
     * CodeIgniter 4 Filter: before() method
     */
    public function before($request = null, $arguments = null)
    {
        self::getClient()->boot();
    }

    /**
     * CodeIgniter 4 Filter: after() method
     */
    public function after($request = null, $response = null, $arguments = null)
    {
        return $response;
    }

    /**
     * CodeIgniter 3 Hook: pre_system / post_controller_constructor
     */
    public static function hook()
    {
        self::getClient()->boot();
    }
}
