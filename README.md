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
| `WEBKERNELAI_REMOTE_UPDATES` | No | Set to `false` to stop the dashboard from updating or repairing the SDK on this website. |
| `WEBKERNELAI_BLOCK_SPAM_FOLDERS` | No | Set to `false` to only report planted spam folders, never close them to visitors. |
| `WEBKERNELAI_CACHE_DIR` | Recommended | Where the SDK stores its cache. Defaults to the system temp folder; on shared hosting, use a private folder outside the web root. |

The SDK stays inactive until both the site ID and pairing secret are set.

## Quick Start

### Laravel

The service provider is registered automatically. In Laravel 11 and newer, add the middleware in `bootstrap/app.php`:

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->append(\WebKernelAI\SDK\Laravel\WebKernelAISecurityMiddleware::class);
})
```

In Laravel 10 and older, add that class to `$middleware` in `app/Http/Kernel.php`.

It reads `services.webkernelai.site_id` and `services.webkernelai.pairing_secret`, falling back to the environment variables above.

### CodeIgniter

**CodeIgniter 4.5 and newer:** put the environment variables in `.env`, then in `app/Config/Filters.php` add the alias and run it first in `$required`, so it also answers the dashboard:

```php
public array $aliases = [
    // ...
    'webkernelai' => \WebKernelAI\SDK\CodeIgniter\WebKernelAISecurityFilter::class,
];

public array $required = [
    'before' => ['webkernelai', 'forcehttps', 'pagecache'],
    // ...
];
```

**CodeIgniter 4.0 to 4.4:** use the standalone code below at the top of `public/index.php`.

**CodeIgniter 3:** in `application/config/config.php`:

```php
$config['enable_hooks'] = TRUE;
$config['composer_autoload'] = FCPATH . 'vendor/autoload.php';
$config['webkernelai_site_id'] = 'your_site_id';
$config['webkernelai_pairing_secret'] = 'your_pairing_secret';
```

and in `application/config/hooks.php`:

```php
$hook['pre_system'] = function () {
    \WebKernelAI\SDK\CodeIgniter\WebKernelAISecurityFilter::hook();
};
```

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

### Trusted IPs and blocked URLs

```php
'whitelisted_ips' => ['203.0.113.10'], // no request limit, blocked URLs or attack checks
'blocked_paths'   => ['/backup'],      // 403 for everyone else, pages below it included
'excluded_routes' => ['/admin'],       // the opposite: the attack checks are skipped here
```

Laravel also reads `WEBKERNELAI_WHITELISTED_IPS` and `WEBKERNELAI_BLOCKED_PATHS` (comma-separated); CodeIgniter reads the same variables, and CodeIgniter 3 also `webkernelai_whitelisted_ips` and `webkernelai_blocked_paths` from its config. Only requests that reach PHP can be blocked: files the web server sends by itself, such as a `.zip` in the web root, must be blocked in the server settings.

## Features
- **Layer-7 WAF**: Protects `$_GET`, `$_POST`, `$_COOKIE`, and `REQUEST_URI` against SQLi, XSS, Traversal, RCE, and wrappers.
- **Upload Guard**: Blocks dangerous extensions and PHP payloads in `$_FILES`.
- **Rate Limiter**: Sliding-window per-IP rate limiting with temporary bans.
- **SEO Engine**: Redirects, meta tags and JSON-LD schemas managed from the dashboard. Schemas are encoded so their values can't break out of the `<script>` tag.
- **Auto-Applied Trust Badge**: when enabled in the dashboard, the badge script is added to your HTML pages automatically (`WebKernelAI\SDK\Security\TrustBadge::inject()`).
- **Async Telemetry**: Batched, HMAC-signed security & request telemetry.

## Updates and repair

The dashboard can update the SDK, or put its original files back if someone changed them. The SDK only installs releases signed with the WebKernelAI release key (`release.json`), never an older version than the one installed, and either replaces all files or none. PHP needs the `openssl` and `zlib` extensions and write access to the SDK folder.

If you use Composer, also run `composer update webkernelai/php-sdk` in your project. Otherwise your next deployment brings the old version back.

## Changelog

### 1.3.1
- **Fixed:** the dashboard's malware scan always reported 0 files and no threats. It now scans every code and page file on the website, and also reports planted folders.
- **New:** recognizes online gambling pages planted in a new folder.
- **New:** closes a planted spam folder to visitors (Apache and LiteSpeed, through a `.htaccess` file in that folder). Nothing is deleted. This only happens when an unknown folder has its own `index.html` and `sitemap.xml` and its page is gambling or Japanese shop spam. If the folder is yours, press **Whitelist** in the dashboard or add it to `allowed_dirs`.

### 1.3.0
- **New:** update the SDK from the dashboard. Only releases signed by WebKernelAI are accepted.
- **New:** the dashboard shows when SDK files were changed, and **Repair** puts the original files back.

### 1.2.0
- **New:** `blocked_paths` closes pages to everyone except whitelisted IPs. Set it in code, or under Blocked URLs in the dashboard's Firewall tab.
- **Changed:** whitelisted IPs now also skip the request limit. Before this they only skipped the attack checks.
- **Fixed:** on Laravel, every HTML page failed with a server error when the middleware was active.
- **Fixed:** the Laravel service provider now builds the client, and reads the environment variables when `services.webkernelai` is not set.
- **Fixed:** on CodeIgniter 4, the filter stopped every page with an error.
- **Fixed:** on PHP 7.4, the SDK crashed when it was loaded.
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
