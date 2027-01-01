<?php
/**
 * Firewall scanner. Generated from waf-rules/ by sync.mjs: do not edit here.
 */

namespace WebKernelAI\SDK\Security;

class WafEngine
{
    /** Longest text checked per value; attacks need far less. */
    private const MAX_LENGTH = 100000;

    private const RULES = [
        ['sqli', 'any', "\x01" . '(?:[\'")]|\\b\\d+) ?\\)* ?\\bunion(?: all| distinct)?[ (]+select\\b' . "\x01i"],
        ['sqli', 'any', "\x01" . '\\bunion(?: all| distinct)?[ (]+select[ (]+(?:null\\b|\\d|@@|\\*|[\'"]|char ?\\(|concat|[\\w.`]+ ?,.{0,300}?\\bfrom\\b|[\\w.`]+ from [\\w.`]+ ?(?:where|limit|--|#|;))' . "\x01i"],
        ['sqli', 'any', "\x01" . '(?:[\'")]|\\b\\d+)[ )]*(?:\\bor\\b|\\band\\b|\\bxor\\b|\\|\\||&&)[ (]*(?:([\'"])(\\w*)\\1 ?(?:=|like) ?\\1\\2|(\\d+) ?(?:=|like) ?\\3\\b|(?:true|1) ?(?:--|#))' . "\x01i"],
        ['sqli', 'any', "\x01" . '[\'"][ )]*(?:\\bor\\b|\\band\\b|\\|\\||&&)[ (]*\\d+ ?[<>] ?\\d+ ?(?:--|#|$)' . "\x01i"],
        ['sqli', 'any', "\x01" . '^[\\w.@-]*\'[ )]*(?:--|#)[ +-]*$' . "\x01i"],
        ['sqli', 'any', "\x01" . '; ?(?:(?:drop|truncate) (?:table|database|schema|view) (?:if exists )?[\\w.`]+ ?(?:--|#|;|$)|delete from [\\w.`]+ ?(?:where\\b|--|#|;)|insert into [\\w.`]+ ?(?:\\(|values\\b|select\\b)|update [\\w.`]+ set [\\w.`]+ ?=)' . "\x01i"],
        ['sqli', 'any', "\x01" . '(?:(?:\\b(?:and|or|xor|select|then|else|rlike)\\b|[,;+|*\'"-]) ?\\(*|^\\(+)(?:pg_)?sleep ?\\( ?\\d+(?:\\.\\d+)? ?\\)' . "\x01i"],
        ['sqli', 'any', "\x01" . '\\bbenchmark ?\\( ?\\d+ ?,|\\bwaitfor delay ?[\'"]|\\b(?:extractvalue|updatexml|load_file) ?\\( ?(?:\\d|[\'"]|0x|concat|null)|\\binto (?:outfile|dumpfile) ?[\'"]|\\binformation_schema ?\\. ?\\w|\\bxp_cmdshell\\b' . "\x01i"],
        ['xss', 'any', "\x01" . '<script[ />]|<script$' . "\x01i"],
        ['xss', 'any', "\x01" . '<[a-z][^>]{0,600}[ /"\'+]on[a-z]{3,30} ?=' . "\x01i"],
        ['xss', 'any', "\x01" . '(?:href|src|action|formaction|data|srcdoc) ?= ?[\'"]? ?(?:javascript|vbscript) ?:' . "\x01i"],
        ['xss', 'any', "\x01" . '^ ?(?:javascript|vbscript):[^ ]*[(=`]|(?:=|^) ?[\'"]?data:text/html[;,]' . "\x01i"],
        ['xss', 'any', "\x01" . '<(?:iframe|object|embed)\\b[^>]{0,600}\\b(?:src|srcdoc|data) ?=' . "\x01i"],
        ['traversal', 'any', "\x01" . '(?:\\.\\.[/\\\\]+){2,}|\\.{4}[/\\\\]{2}|\\.\\.[/\\\\]+(?:etc|proc|windows|wp-config\\.php|\\.env)\\b' . "\x01i"],
        ['traversal', 'any', "\x01" . '/etc/(?:passwd|shadow)\\b|/proc/self/(?:environ|cmdline|fd)\\b|[/\\\\](?:boot|win)\\.ini\\b' . "\x01i"],
        ['rce', 'any', "\x01" . '(?:[;|&`]|\\$\\() ?(?:cat|less|head|tail|more) +[/~.]|(?:[;|&`]|\\$\\() ?(?:whoami|uname|ifconfig|ipconfig|netstat)\\b(?: -\\w+)? ?(?:[;|&`#)]|$)|(?:[|&`]|\\$\\() ?id ?(?:[;|&`)]|$)|;id(?:[;|&]|$)' . "\x01i"],
        ['rce', 'any', "\x01" . '(?:[;|&`]|\\$\\() ?(?:curl|wget) +(?:-\\w+ +)*[\'"]?https?://|(?:[;|&`]|\\$\\() ?(?:nc|ncat) +-|\\b(?:ba|z|k|da)?sh +-[ci] |(?:[;|&`]|\\$\\() ?/bin/(?:ba|da|z)?sh\\b|(?:[;|&`]|\\$\\() ?(?:python3?|perl|php|ruby) +-[cer] |(?:[;|&`]|\\$\\() ?rm +-r' . "\x01i"],
        ['rce', 'any', "\x01" . '<\\?(?:php\\b|=)|\\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open|exec)\\((?:\\$|[\'"]|base64_decode|gzinflate|str_rot13)' . "\x01i"],
        ['rce', 'any', "\x01" . '\\$\\{jndi:|\\$\\{[^}$]{0,40}\\$\\{(?:lower:|upper:|env:|sys:|[^}$]{0,40}:-)|(?:\\{\\{|\\$\\{|<%=) ?(?:\\d+ ?\\* ?\\d+ ?(?:\\}|%)|[^}]{0,100}(?:__class__|getruntime|constructor\\.constructor))' . "\x01i"],
        ['wrappers', 'any', "\x01" . '\\b(?:php://(?:input|filter)|phar://|expect://|data://text)' . "\x01i"],
        ['sensitive_file', 'path', "\x01" . '/\\.(?:env(?:\\.[\\w.-]+)?|git(?:/.*)?|svn(?:/.*)?|hg(?:/.*)?|aws/.*|ssh/.*|htpasswd|ds_store)$|/wp-config\\.php[.~\\w-]+$' . "\x01i"],
        ['wp_probe', 'path', "\x01" . '/(?:xmlrpc|wp-login|setup-config)\\.php\\b|/wp-admin/install\\.php\\b|/wp-content/plugins/' . "\x01i"],
    ];

    private const CLOUDFLARE = [
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    ];

    /** Undo the usual disguises (extra URL encoding, SQL comments, odd spacing) before matching. */
    public static function normalize(string $text): string
    {
        $text = substr($text, 0, self::MAX_LENGTH);
        for ($i = 0; $i < 2; $i++) {
            $text = (string) preg_replace_callback('/%([0-7][0-9a-f])/i', static function ($m) {
                return chr((int) hexdec($m[1]));
            }, $text);
        }
        $text = str_replace("\0", '', $text);
        $text = (string) preg_replace('~/\*!\d*|/\*[^*]{0,200}\*/|\*/~', ' ', $text);
        return (string) preg_replace('/[\x01-\x20]+/', ' ', $text);
    }

    /** Type of attack found in one piece of text, or null. $scope is "value" or "path". */
    public static function match(string $text, string $scope = 'value'): ?string
    {
        if ($text === '') {
            return null;
        }
        $text = self::normalize($text);
        foreach (self::RULES as [$type, $ruleScope, $pattern]) {
            if (($ruleScope === 'any' || $ruleScope === $scope) && preg_match($pattern, $text) === 1) {
                return $type;
            }
        }
        return null;
    }

    /** First attack in a value or nested array, names included: ['type' => ..., 'key' => ...] or null. */
    public static function scan($data, string $key = ''): ?array
    {
        if (is_array($data)) {
            foreach ($data as $name => $value) {
                $fullKey = $key === '' ? (string) $name : $key . '.' . $name;
                $type = is_string($name) ? self::match($name) : null;
                $found = $type !== null ? ['type' => $type, 'key' => $fullKey] : self::scan($value, $fullKey);
                if ($found !== null) {
                    return $found;
                }
            }
            return null;
        }
        $type = is_string($data) ? self::match($data) : null;
        return $type !== null ? ['type' => $type, 'key' => $key] : null;
    }

    /** Body of a request PHP doesn't parse into $_POST (JSON, XML, plain text), or null. */
    public static function rawBody()
    {
        $contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''));
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        $isParsedForm = $method === 'POST' && preg_match('~^(?:multipart/form-data|application/x-www-form-urlencoded)~', $contentType) === 1;
        if ($method === 'GET' || $method === 'HEAD' || $isParsedForm
            || preg_match('~^(?:multipart/|image/|video/|audio/|application/(?:octet-stream|zip|pdf))~', $contentType) === 1) {
            return null;
        }
        $body = (string) file_get_contents('php://input', false, null, 0, 1048576);
        if ($body === '') {
            return null;
        }
        $json = json_decode($body, true);
        if ($json !== null) {
            return is_array($json) ? $json : (string) $json;
        }
        if (strpos($contentType, 'x-www-form-urlencoded') !== false) {
            parse_str($body, $form);
            return $form;
        }
        return $body;
    }

    /** Request path, decoded once. */
    public static function requestPath(): string
    {
        return rawurldecode((string) strtok((string) ($_SERVER['REQUEST_URI'] ?? '/'), '?'));
    }

    /** True when the path is one of the given paths or below it. "/a/../b" tricks never match. */
    public static function pathListed(string $path, array $paths): bool
    {
        if (strpos($path, '..') !== false || strpos($path, '//') !== false || strpos($path, '%') !== false) {
            return false;
        }
        foreach ($paths as $allowed) {
            $allowed = '/' . trim((string) $allowed, '/');
            if ($allowed !== '/' && ($path === $allowed || strpos($path, $allowed . '/') === 0)) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when the request asks for a blocked URL or a page below it. Unlike pathListed(), odd
     * spellings of the address ("//", "..", capitals, "/index.php/page") still match.
     */
    public static function requestBlocked(array $paths): bool
    {
        if (!$paths) {
            return false;
        }
        $requested = [self::cleanPath(self::requestPath())];
        // Some frameworks also open a page as "/?/page" or "/index.php?/page".
        $query = (string) (explode('?', (string) ($_SERVER['REQUEST_URI'] ?? ''), 2)[1] ?? '');
        $query = rawurldecode(explode('&', $query, 2)[0]);
        if ($query !== '' && $query[0] === '/') {
            $requested[] = self::cleanPath(explode('?', $query, 2)[0]);
        }
        foreach ($paths as $blocked) {
            $blocked = self::cleanPath(rawurldecode(trim((string) $blocked)));
            foreach ($requested as $path) {
                if ($blocked !== '/' && ($path === $blocked || strpos($path, $blocked . '/') === 0)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** One spelling for every way to write the same address. */
    private static function cleanPath(string $path): string
    {
        $path = (string) preg_replace('~^https?://[^/]*~i', '', str_replace(["\0", '\\'], ['', '/'], $path));
        $path = function_exists('mb_strtolower') ? mb_strtolower($path, 'UTF-8') : strtolower($path);
        $parts = [];
        foreach (explode('/', $path) as $part) {
            if ($part === '..') {
                array_pop($parts);
            } elseif ($part !== '' && $part !== '.') {
                $parts[] = $part;
            }
        }
        $last = count($parts) - 1;
        foreach ($parts as $i => $part) {
            if ($part === 'index.php' && $i < $last) {
                unset($parts[$i]);
            }
        }
        return '/' . implode('/', $parts);
    }

    /** True when the IP is in a list of addresses and CIDR ranges. */
    public static function ipListed(string $ip, array $list): bool
    {
        $address = @inet_pton($ip);
        if ($address === false) {
            return false;
        }
        foreach ($list as $entry) {
            $parts = explode('/', (string) $entry, 2);
            $network = @inet_pton($parts[0]);
            if ($network === false || strlen($network) !== strlen($address)) {
                continue;
            }
            $bits = isset($parts[1]) ? (int) $parts[1] : strlen($network) * 8;
            $bytes = intdiv($bits, 8);
            $rest = $bits % 8;
            if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) {
                continue;
            }
            $mask = (0xFF << (8 - $rest)) & 0xFF;
            if ($rest === 0 || (ord($address[$bytes]) & $mask) === (ord($network[$bytes]) & $mask)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The visitor's IP. Forwarding headers can be faked, so they only count when the connection
     * really comes from Cloudflare or a proxy the site owner listed.
     */
    public static function clientIp(array $trustedProxies = []): string
    {
        $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        $headers = [];
        if (in_array('*', $trustedProxies, true) || self::ipListed($remote, $trustedProxies)) {
            $headers = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR'];
        } elseif (self::ipListed($remote, self::CLOUDFLARE)) {
            $headers = ['HTTP_CF_CONNECTING_IP'];
        }
        foreach ($headers as $header) {
            $candidate = trim(explode(',', (string) ($_SERVER[$header] ?? ''))[0]);
            if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                return $candidate;
            }
        }
        return $remote;
    }

    /** Settings from the dashboard with anything invalid dropped. */
    public static function cleanSettings($settings): array
    {
        $settings = is_array($settings) ? $settings : [];
        $strings = static function ($list): array {
            return is_array($list) ? array_values(array_unique(array_map('trim', array_filter($list, 'is_string')))) : [];
        };
        $isIp = static function (string $entry): bool {
            $parts = explode('/', $entry, 2);
            $isV4 = filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
            if (!$isV4 && filter_var($parts[0], FILTER_VALIDATE_IP) === false) {
                return false;
            }
            return !isset($parts[1]) || (ctype_digit($parts[1]) && (int) $parts[1] >= ($isV4 ? 8 : 16) && (int) $parts[1] <= ($isV4 ? 32 : 128));
        };
        $isPath = static function (string $path): bool {
            return strlen($path) <= 255 && trim($path, '/') !== '' && $path[0] === '/' && strpos($path, '..') === false;
        };
        return [
            'mode'          => in_array($settings['mode'] ?? '', ['block', 'monitor', 'off'], true) ? $settings['mode'] : 'block',
            'blocked_ips'   => array_slice(array_values(array_filter($strings($settings['blocked_ips'] ?? []), $isIp)), 0, 500),
            'allowed_ips'   => array_slice(array_values(array_filter($strings($settings['allowed_ips'] ?? []), $isIp)), 0, 100),
            'allowed_paths' => array_slice(array_values(array_filter($strings($settings['allowed_paths'] ?? []), $isPath)), 0, 100),
            'blocked_paths' => array_slice(array_values(array_filter($strings($settings['blocked_paths'] ?? []), $isPath)), 0, 100),
        ];
    }
}
