<?php

namespace WebKernelAI\SDK\Security;

/**
 * Closes a planted spam folder to visitors with a .htaccess file (Apache and LiteSpeed). Nothing is deleted, and the
 * owner can open the folder again from the dashboard.
 */
class FolderBlock
{
    private const MARK     = '# WebKernelAI closed this folder: it contains spam pages.';
    private const ORIGINAL = '.htaccess.wka-original';
    private const ALLOWED  = '.webkernelai-allowed';

    /** @return string closed, allowed (the owner opened it) or failed */
    public static function close(string $rootDir, string $folder, string $secret): string
    {
        $path = self::path($rootDir, $folder);
        if ($path === null) {
            return 'failed';
        }
        if (self::isAllowed($path, $folder, $secret)) {
            return 'allowed';
        }
        $file = $path . '/.htaccess';
        if (is_link($file)) {
            return 'failed';
        }
        $rules = self::rules();
        if (is_file($file)) {
            if (@file_get_contents($file) === $rules) {
                return 'closed';
            }
            if (!self::isClosed($path) && !@rename($file, $path . '/' . self::ORIGINAL)) {
                return 'failed';
            }
        }
        $temp = $path . '/.htaccess.' . bin2hex(random_bytes(4));
        if (@file_put_contents($temp, $rules) !== strlen($rules) || !@rename($temp, $file)) {
            @unlink($temp);
            return 'failed';
        }
        @chmod($file, 0644);
        return 'closed';
    }

    /** Opens the folder and remembers it. The note is signed, so planted files can't contain a valid one. */
    public static function open(string $rootDir, string $folder, string $secret): bool
    {
        $path = self::path($rootDir, $folder);
        if ($path === null || $secret === '' || @file_put_contents($path . '/' . self::ALLOWED, self::note($folder, $secret)) === false) {
            return false;
        }
        if (self::isClosed($path)) {
            if (!@unlink($path . '/.htaccess')) {
                return false;
            }
            if (is_file($path . '/' . self::ORIGINAL)) {
                @rename($path . '/' . self::ORIGINAL, $path . '/.htaccess');
            }
        }
        return true;
    }

    /** Takes back open(): the next check may close the folder again. */
    public static function forget(string $rootDir, string $folder): bool
    {
        $path = self::path($rootDir, $folder);
        return $path !== null && (!is_file($path . '/' . self::ALLOWED) || @unlink($path . '/' . self::ALLOWED));
    }

    public static function isClosed(string $path): bool
    {
        return strpos((string) @file_get_contents($path . '/.htaccess', false, null, 0, 200), self::MARK) === 0;
    }

    private static function isAllowed(string $path, string $folder, string $secret): bool
    {
        return $secret !== '' && hash_equals(self::note($folder, $secret), trim((string) @file_get_contents($path . '/' . self::ALLOWED)));
    }

    private static function note(string $folder, string $secret): string
    {
        return hash_hmac('sha256', 'allow-folder:' . $folder, $secret);
    }

    /** Only a real folder directly inside the website's root. */
    private static function path(string $rootDir, string $folder): ?string
    {
        $root = realpath($rootDir);
        if ($root === false || $folder === '' || $folder[0] === '.' || strpbrk($folder, "/\\\0") !== false) {
            return null;
        }
        $path = $root . DIRECTORY_SEPARATOR . $folder;
        return is_dir($path) && !is_link($path) && realpath($path) === $path ? $path : null;
    }

    /** 410 Gone: search engines drop the spam page sooner than with 403. */
    private static function rules(): string
    {
        return self::MARK . "\n"
            . "# If this folder is yours, press \"Whitelist\" on your website's page in the WebKernelAI dashboard.\n"
            . "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule ^ - [G,L]\n</IfModule>\n"
            . "<IfModule !mod_rewrite.c>\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n"
            . "<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n</IfModule>\n";
    }
}
