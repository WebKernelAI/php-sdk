# WebKernelAI PHP SDK

Official **WebKernelAI** Application Security, WAF, Rate Limiting, Malware Scanner, and Request Telemetry SDK for **PHP 7.4+**, **Laravel**, and **CodeIgniter**.

## Installation

```bash
composer require webkernelai/php-sdk
```

## Environment Variables

```env
WEBKERNELAI_SITE_ID=your_site_id
WEBKERNELAI_PAIRING_SECRET=your_pairing_secret
WEBKERNELAI_API_URL=https://api.webkernelai.com

# Optional
WEBKERNELAI_TRUSTED_PROXIES=203.0.113.10,203.0.113.11
WEBKERNELAI_ADMIN_SESSION_KEYS=my_admin_flag
WEBKERNELAI_CACHE_DIR=/path/outside/web/root/webkernelai_cache
```

| Variable | Required | What it does |
| --- | --- | --- |
| `WEBKERNELAI_SITE_ID` | Yes | Your site ID from the WebKernelAI dashboard. |
| `WEBKERNELAI_PAIRING_SECRET` | Yes | The pairing secret from the dashboard. `WEBKERNELAI_HMAC_SECRET` is still accepted for older setups. |
| `WEBKERNELAI_API_URL` | No | WebKernelAI API address. Defaults to `https://api.webkernelai.com`. |
| `WEBKERNELAI_TRUSTED_PROXIES` | Behind a CDN or proxy | Comma-separated IPs of your proxies, or `*` if your server only accepts traffic from the proxy. Forwarded IP headers (`CF-Connecting-IP`, `X-Forwarded-For`) are only used for requests from these addresses; otherwise the rate limiter uses `REMOTE_ADDR`, so visitors can't fake their IP. |
| `WEBKERNELAI_ADMIN_SESSION_KEYS` | No | Extra session keys that mark an **administrator** session. The firewall skips its checks for admin sessions only. Built-in keys: `admin_id`, `is_admin`, `admin_logged_in`. Don't list keys that are set for every signed-in user. |
| `WEBKERNELAI_CACHE_DIR` | Recommended | Where the SDK stores its cache. Defaults to the system temp folder; on shared hosting, use a private folder outside the web root. |

The SDK stays inactive until both the site ID and pairing secret are set.

## Quick Start

### Laravel

The service provider is registered automatically. Add the middleware to your HTTP kernel:

```php
\WebKernelAI\SDK\Laravel\WebKernelAISecurityMiddleware::class
```

It reads `services.webkernelai.site_id` and `services.webkernelai.pairing_secret`, falling back to the environment variables above.

### CodeIgniter

Register `\WebKernelAI\SDK\CodeIgniter\WebKernelAISecurityFilter` as a filter (CodeIgniter 4) or call `WebKernelAISecurityFilter::hook()` from a `pre_system` hook (CodeIgniter 3). It reads the environment variables above, or `webkernelai_site_id` and `webkernelai_pairing_secret` from your config.

### Standalone PHP (`auto_prepend_file` or `index.php`)

```php
<?php
require __DIR__ . '/vendor/autoload.php';

$client = new \WebKernelAI\SDK\Client([
    'site_id'        => getenv('WEBKERNELAI_SITE_ID'),
    'pairing_secret' => getenv('WEBKERNELAI_PAIRING_SECRET'),
]);
$client->boot();
```

Without Composer, `require 'path/to/webkernelai-php-sdk/bootstrap.php';` boots the SDK from the environment variables.

## Features
- **Layer-7 WAF**: Protects `$_GET`, `$_POST`, `$_COOKIE`, and `REQUEST_URI` against SQLi, XSS, Traversal, RCE, and wrappers.
- **Upload Guard**: Blocks dangerous extensions and PHP payloads in `$_FILES`.
- **Rate Limiter**: Sliding-window per-IP rate limiting with temporary bans.
- **SEO Engine**: Redirects, meta tags and JSON-LD schemas managed from the dashboard. Schemas are encoded so their values can't break out of the `<script>` tag.
- **Auto-Applied Trust Badge**: when enabled in the dashboard, the badge script is added to your HTML pages automatically (`WebKernelAI\SDK\Security\TrustBadge::inject()`).
- **Async Telemetry**: Batched, HMAC-signed security & request telemetry.

## Changelog

### 1.2.0
- **New:** request telemetry. Each request's outcome (allowed, blocked, rate-limited) is batched and sent, HMAC-signed, to the dashboard, which fills the "Cloud WAF & Zero-Trust Attack Shield" panel. Before this the panel always showed "Telemetry Offline" for PHP SDK sites.
- **Fixed:** llms.txt / robots.txt saved in the dashboard could be ignored: they were kept in two different places, and the copy expired after 30 days. They are now stored in one place, permanently.
- **Fixed:** a physical `llms.txt` / `robots.txt` in the document root is served by the web server before PHP runs, so dashboard edits never showed. If the file is writable, the SDK now writes the dashboard content into it (the original is kept as `<file>.wka-backup`).
- **Fixed:** the dashboard's sitemap on/off switch had no effect.
- **New:** `security-overview` action (PHP version for the dashboard). `ping` reports only the actions the SDK actually implements.

### 1.1.1
- **Fixed:** `Client::boot()` crashed on every request (`Call to undefined method Config::get()`). With `bootstrap.php` the error was only logged, so the firewall, rate limiter, security headers, SEO rules and trust badge never ran. Update as soon as possible.
- **Fixed:** the trust badge class was in the wrong namespace and couldn't be loaded, so the badge never appeared.
- **Security:** JSON-LD schemas are re-encoded with `<` and `>` escaped, closing a script-injection hole.
- **Security:** the firewall no longer turns off for every signed-in user. Only administrator session keys skip it (see `WEBKERNELAI_ADMIN_SESSION_KEYS`).
- **Security:** the rate limiter only trusts forwarded IP headers from `WEBKERNELAI_TRUSTED_PROXIES`.
- **Docs:** corrected the secret's name (`pairing_secret` / `WEBKERNELAI_PAIRING_SECRET`) and the class names in the examples. The old `hmac_secret` name still works.

## License
MIT
