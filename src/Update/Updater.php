<?php

namespace WebKernelAI\SDK\Update;

/** Compares the SDK's files with its signed release, and replaces them with a signed release. */
final class Updater
{
    private string $dir;
    private bool $allowed;
    private ?array $publicKeys;

    public function __construct(bool $allowed = true, ?string $dir = null, ?array $publicKeys = null)
    {
        $this->allowed    = $allowed;
        $this->dir        = rtrim(str_replace('\\', '/', $dir ?? dirname(__DIR__, 2)), '/');
        $this->publicKeys = $publicKeys;
    }

    /**
     * state: "ok", "changed", or "unknown" when there is no signed release to compare with.
     * Someone who can edit the SDK can also edit this answer; installing the release again does
     * not depend on it.
     */
    public function status(): array
    {
        $blocked = $this->blockedReason();
        $status = [
            'state'      => 'unknown',
            'version'    => null,
            'changed'    => [],
            'missing'    => [],
            'extra'      => [],
            'can_update' => $blocked === null,
            'reason'     => $blocked,
        ];
        $release = $this->installedRelease();
        if ($release === null) {
            return $status;
        }

        $status['version'] = $release->version();
        foreach ($release->files() as $path => $hash) {
            $content = is_file("{$this->dir}/{$path}") ? @file_get_contents("{$this->dir}/{$path}") : false;
            if ($content === false) {
                $status['missing'][] = $path;
            } elseif (!hash_equals($hash, Release::hash($content))) {
                $status['changed'][] = $path;
            }
        }
        $status['extra'] = $this->extraFiles($release->files());
        $status['state'] = $status['missing'] || $status['changed'] || $status['extra'] ? 'changed' : 'ok';
        return $status;
    }

    /**
     * @param string $releaseJson the release's release.json
     * @param string $package     base64 of gzipped JSON: {"src/Client.php": "<?php ...", ...}
     * @throws \RuntimeException with a message for the site owner; nothing has changed then
     */
    public function install(string $releaseJson, string $package): array
    {
        $blocked = $this->blockedReason();
        if ($blocked !== null) {
            throw new \RuntimeException($blocked);
        }
        $release = Release::fromJson($releaseJson, $this->publicKeys);
        if ($release === null) {
            throw new \RuntimeException('This update is not signed by WebKernelAI, so it was refused.');
        }
        if (version_compare(PHP_VERSION, $release->minPhp(), '<')) {
            throw new \RuntimeException("Version {$release->version()} needs PHP {$release->minPhp()} or newer. This website runs PHP " . PHP_VERSION . '.');
        }
        // An old release is signed too, but may have known holes.
        $installed = $this->installedRelease();
        if ($installed !== null && version_compare($release->version(), $installed->version(), '<')) {
            throw new \RuntimeException("Version {$installed->version()} is installed. Going back to {$release->version()} is not allowed.");
        }
        $files = $this->unpack($package, $release);

        $lock = @fopen(sys_get_temp_dir() . '/wka_update_' . md5($this->dir) . '.lock', 'c');
        if ($lock && !flock($lock, LOCK_EX | LOCK_NB)) {
            throw new \RuntimeException('Another update is running. Try again in a minute.');
        }
        @set_time_limit(120);
        ignore_user_abort(true);
        try {
            $this->replaceFiles($files + [Release::FILE => $releaseJson]);
            $this->removeOldFiles($installed, $release);
        } finally {
            if ($lock) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }

        $managed = class_exists('Composer\Autoload\ClassLoader', false) && strpos($this->dir, '/vendor/') !== false;
        return ['version' => $release->version(), 'composer' => $managed] + ['integrity' => $this->status()];
    }

    private function installedRelease(): ?Release
    {
        $json = @file_get_contents("{$this->dir}/" . Release::FILE);
        return is_string($json) ? Release::fromJson($json, $this->publicKeys) : null;
    }

    /** Why this website can't be updated from the dashboard, or null when it can. */
    private function blockedReason(): ?string
    {
        if (!$this->allowed) {
            return 'Updates from the dashboard are turned off in the SDK settings of this website.';
        }
        if (!function_exists('openssl_verify') || !function_exists('gzdecode')) {
            return 'PHP needs the openssl and zlib extensions to update the SDK.';
        }
        if (file_exists("{$this->dir}/.git")) {
            return 'The SDK folder is a git checkout. Update it with git.';
        }
        foreach ((array) spl_autoload_functions() as $loader) {
            if (is_array($loader) && is_object($loader[0]) && method_exists($loader[0], 'isClassMapAuthoritative') && $loader[0]->isClassMapAuthoritative()) {
                return 'Composer is set to a fixed class list on this website. Update the SDK with Composer.';
            }
        }
        foreach ([$this->dir, "{$this->dir}/src", "{$this->dir}/src/Client.php"] as $path) {
            if (file_exists($path) && !is_writable($path)) {
                return 'PHP is not allowed to change the SDK files on this website. Update the SDK with Composer.';
            }
        }
        return null;
    }

    /** @return array<string, string> every file of the release, each checked against its signed hash */
    private function unpack(string $package, Release $release): array
    {
        $raw  = base64_decode($package, true);
        $json = $raw ? @gzdecode($raw, 20 * 1024 * 1024) : false;
        $sent = $json ? json_decode($json, true) : null;
        $files = [];
        foreach ($release->files() as $path => $hash) {
            $content = is_array($sent) ? ($sent[$path] ?? null) : null;
            if (!is_string($content) || !hash_equals($hash, Release::hash($content))) {
                throw new \RuntimeException('The update is incomplete or was changed on the way, so it was refused.');
            }
            $files[$path] = $content;
        }
        return $files;
    }

    /** All or nothing: new files are written next to the old ones first, and a failure puts everything back. */
    private function replaceFiles(array $files): void
    {
        $suffix = '.wka-' . bin2hex(random_bytes(6));
        $undo   = [];
        // New files go first, so a page loading right now never misses a class.
        uksort($files, function ($a, $b) {
            return [$a === Release::FILE, is_file("{$this->dir}/{$a}")] <=> [$b === Release::FILE, is_file("{$this->dir}/{$b}")];
        });
        try {
            foreach ($files as $path => $content) {
                $target = "{$this->dir}/{$path}";
                if (!is_dir(dirname($target)) && !@mkdir(dirname($target), 0755, true) && !is_dir(dirname($target))) {
                    throw new \RuntimeException("Could not create the folder for {$path}.");
                }
                if (@file_put_contents($target . $suffix, $content) !== strlen($content)) {
                    throw new \RuntimeException("Could not write {$path}. Check the free disk space and file permissions.");
                }
                @chmod($target . $suffix, is_file($target) ? (fileperms($target) & 0777) : 0644);
            }
            foreach ($files as $path => $content) {
                $target = "{$this->dir}/{$path}";
                $undo[$path] = is_file($target) ? (string) file_get_contents($target) : null;
                if (!@rename($target . $suffix, $target)) {
                    throw new \RuntimeException("Could not replace {$path}.");
                }
                $this->forget($target);
            }
        } catch (\Throwable $e) {
            foreach ($undo as $path => $old) {
                $target = "{$this->dir}/{$path}";
                $old === null ? @unlink($target) : @file_put_contents($target, $old, LOCK_EX);
                $this->forget($target);
            }
            foreach ($files as $path => $content) {
                @unlink("{$this->dir}/{$path}{$suffix}");
            }
            throw new \RuntimeException($e->getMessage() . ' The SDK was left as it was.');
        }
    }

    /** Only files the previous signed release brought; anything else is not ours to delete. */
    private function removeOldFiles(?Release $installed, Release $release): void
    {
        foreach (array_keys(array_diff_key($installed ? $installed->files() : [], $release->files())) as $path) {
            @unlink("{$this->dir}/{$path}");
            $this->forget("{$this->dir}/{$path}");
        }
    }

    /** PHP files in the SDK's code folder that the release doesn't have. Reported, never deleted. */
    private function extraFiles(array $known): array
    {
        $extra = [];
        if (is_dir("{$this->dir}/src")) {
            $found = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator("{$this->dir}/src", \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD);
            foreach ($found as $file) {
                $path = substr(str_replace('\\', '/', $file->getPathname()), strlen($this->dir) + 1);
                if (!isset($known[$path]) && preg_match('/\.(?:php\d?|phtml|phar)$/i', $path)) {
                    $extra[] = $path;
                }
            }
        }
        sort($extra);
        return array_slice($extra, 0, 50);
    }

    /** PHP may keep the old code in memory otherwise. */
    private function forget(string $file): void
    {
        clearstatcache(true, $file);
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($file, true);
        }
    }
}
