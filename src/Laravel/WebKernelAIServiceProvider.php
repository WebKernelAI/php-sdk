<?php

namespace WebKernelAI\SDK\Laravel;

use WebKernelAI\SDK\Client;
use WebKernelAI\SDK\ConfigBuilder;

if (!class_exists('Illuminate\Support\ServiceProvider')) {
    abstract class BaseServiceProvider
    {
        protected $app;
        public function __construct($app = null) { $this->app = $app; }
    }
} else {
    class_alias('Illuminate\Support\ServiceProvider', 'WebKernelAI\SDK\Laravel\BaseServiceProvider');
}

class WebKernelAIServiceProvider extends BaseServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(Client::class, function ($app) {
            $config = ConfigBuilder::make()
                ->siteId((string) (config('services.webkernelai.site_id') ?: env('WEBKERNELAI_SITE_ID', '')))
                ->pairingSecret((string) (config('services.webkernelai.pairing_secret') ?: env('WEBKERNELAI_PAIRING_SECRET', '')))
                ->cacheDir(storage_path('framework/cache/webkernelai'))
                ->build();

            return new Client($config);
        });
    }

    public function boot(): void
    {
        // Auto-boot security headers and WAF when registered as Laravel middleware
    }
}
