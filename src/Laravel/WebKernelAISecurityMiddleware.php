<?php

namespace WebKernelAI\SDK\Laravel;

use Closure;
use WebKernelAI\SDK\Client;

class WebKernelAISecurityMiddleware
{
    private Client $sdk;

    public function __construct()
    {
        $this->sdk = new Client([
            'site_id'         => config('services.webkernelai.site_id') ?: env('WEBKERNELAI_SITE_ID'),
            'pairing_secret'  => config('services.webkernelai.pairing_secret') ?: env('WEBKERNELAI_PAIRING_SECRET'),
            'excluded_routes' => config('services.webkernelai.excluded_routes') ?: (env('WEBKERNELAI_EXCLUDED_ROUTES') ? explode(',', env('WEBKERNELAI_EXCLUDED_ROUTES')) : ['/admin', '/backend', '/administrator', '/nova', '/filament', '/dashboard']),
            'whitelisted_ips' => config('services.webkernelai.whitelisted_ips') ?: (env('WEBKERNELAI_WHITELISTED_IPS') ? explode(',', env('WEBKERNELAI_WHITELISTED_IPS')) : []),
            'blocked_paths'   => config('services.webkernelai.blocked_paths') ?: (env('WEBKERNELAI_BLOCKED_PATHS') ? explode(',', env('WEBKERNELAI_BLOCKED_PATHS')) : []),
            'cache_dir'       => storage_path('framework/cache/webkernelai'),
        ]);
    }

    public function handle($request, Closure $next)
    {
        // Handles headers, WAF and the remote sync endpoint. It also starts the output buffer that
        // adds the dashboard's meta tags and schemas when the page is sent, so nothing is added here.
        $this->sdk->boot();

        return $next($request);
    }
}
