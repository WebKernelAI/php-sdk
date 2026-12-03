# WebKernelAI PHP SDK

Official **WebKernelAI** Application Security, WAF, Rate Limiting, Malware Scanner, and Request Telemetry SDK for **PHP 8.0+**, **Laravel**, and **CodeIgniter**.

## Installation

```bash
composer require webkernelai/php-sdk
```

## Environment Variables

```env
WEBKERNELAI_SITE_ID=your_site_id
WEBKERNELAI_HMAC_SECRET=your_hmac_secret
WEBKERNELAI_API_URL=https://api.webkernelai.com
```

## Quick Start

### Laravel Middleware
Register `\WebKernelAI\Laravel\WebKernelAISecurityMiddleware::class` in your HTTP kernel.

### Standalone PHP (`auto_prepend_file` or `index.php`)
```php
<?php
require __DIR__ . '/vendor/autoload.php';

$client = new \WebKernelAI\Client([
    'site_id' => getenv('WEBKERNELAI_SITE_ID'),
    'hmac_secret' => getenv('WEBKERNELAI_HMAC_SECRET'),
]);
$client->boot();
```

## Features
- **Layer-7 WAF**: Protects `$_GET`, `$_POST`, `$_COOKIE`, and `REQUEST_URI` against SQLi, XSS, Traversal, RCE, and wrappers.
- **Upload Guard**: Blocks dangerous extensions and PHP payloads in `$_FILES`.
- **Rate Limiter**: Sliding-window per-IP rate limiting with temporary bans.
- **Auto-Applied Trust Badge**: `WebKernelAI\Security\TrustBadge::inject()` renders the verified badge without manual scripts.
- **Async Telemetry**: Batched, HMAC-signed security & request telemetry.

## License
MIT
