<?php

namespace WebKernelAI\SDK\Tests;

use PHPUnit\Framework\TestCase;
use WebKernelAI\SDK\Config;
use WebKernelAI\SDK\Http\RequestTelemetry;
use WebKernelAI\SDK\Update\Release;
use WebKernelAI\SDK\Update\Updater;

class UpdaterTest extends TestCase
{
    private const V1 = ['autoload.php' => "<?php // 1\n", 'src/Client.php' => "<?php // client 1\n", 'src/Old.php' => "<?php // old\n"];
    private const V2 = ['autoload.php' => "<?php // 2\n", 'src/Client.php' => "<?php // client 2\n", 'src/Deep/New.php' => "<?php // new\n"];

    private string $dir;
    private $key;
    private array $keys;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/wk_updater_' . bin2hex(random_bytes(4));
        $this->key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $this->keys = [openssl_pkey_get_details($this->key)['key']];
        foreach (self::V1 + [Release::FILE => $this->release('1.0.0', self::V1)] as $path => $content) {
            @mkdir(dirname("{$this->dir}/{$path}"), 0777, true);
            file_put_contents("{$this->dir}/{$path}", $content);
        }
    }

    protected function tearDown(): void
    {
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $item) {
            $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
        }
        rmdir($this->dir);
    }

    private function release(string $version, array $files, array $override = [], $key = null): string
    {
        $payload = json_encode($override + ['package' => 'webkernelai/php-sdk', 'version' => $version, 'php' => '7.4', 'files' => array_map([Release::class, 'hash'], $files)]);
        openssl_sign($payload, $signature, $key ?? $this->key, OPENSSL_ALGO_SHA256);
        return json_encode(['payload' => $payload, 'signature' => base64_encode($signature)]);
    }

    private function pack(array $files): string
    {
        return base64_encode(gzencode(json_encode($files)));
    }

    private function updater(bool $allowed = true): Updater
    {
        return new Updater($allowed, $this->dir, $this->keys);
    }

    private function contents(): array
    {
        $found = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS)) as $file) {
            $path = substr(str_replace('\\', '/', $file->getPathname()), strlen(str_replace('\\', '/', $this->dir)) + 1);
            $found[$path] = file_get_contents($file->getPathname());
        }
        unset($found[Release::FILE]);
        ksort($found);
        return $found;
    }

    private function assertRefused(string $reason, string $release, string $package, ?Updater $updater = null): void
    {
        $before = $this->contents();
        try {
            ($updater ?? $this->updater())->install($release, $package);
            $this->fail("Accepted: {$reason}");
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString($reason, $e->getMessage());
        }
        $this->assertSame($before, $this->contents(), 'nothing may change');
    }

    public function testUpdateReplacesAddsAndRemovesFiles(): void
    {
        $this->assertSame('ok', $this->updater()->status()['state']);
        $result = $this->updater()->install($this->release('1.1.0', self::V2), $this->pack(self::V2));
        $this->assertSame(['1.1.0', 'ok'], [$result['version'], $result['integrity']['state']]);
        $this->assertSame(['autoload.php', 'src/Client.php', 'src/Deep/New.php'], array_keys($this->contents()));
    }

    public function testRepairPutsOriginalFilesBackAndKeepsUnknownOnes(): void
    {
        file_put_contents("{$this->dir}/src/Client.php", '<?php // edited');
        unlink("{$this->dir}/src/Old.php");
        file_put_contents("{$this->dir}/src/shell.php", '<?php // not ours');
        $status = $this->updater()->status();
        $this->assertSame(['changed', ['src/Client.php'], ['src/Old.php'], ['src/shell.php']], [$status['state'], $status['changed'], $status['missing'], $status['extra']]);

        $result = $this->updater()->install($this->release('1.0.0', self::V1), $this->pack(self::V1));
        $this->assertSame([[], [], ['src/shell.php']], [$result['integrity']['changed'], $result['integrity']['missing'], $result['integrity']['extra']]);
    }

    public function testWindowsLineEndingsAreNotAChange(): void
    {
        file_put_contents("{$this->dir}/src/Client.php", str_replace("\n", "\r\n", self::V1['src/Client.php']));
        $this->assertSame('ok', $this->updater()->status()['state']);
    }

    public function testRefusesAnythingNotSignedByUs(): void
    {
        $evil = ['autoload.php' => '<?php system($_GET[1]);'] + self::V2;
        $good = $this->release('1.1.0', self::V2);
        $stranger = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $this->assertRefused('not signed', $this->release('1.1.0', $evil, [], $stranger), $this->pack($evil));
        $this->assertRefused('not signed', str_replace('1.1.0', '1.1.9', $good), $this->pack(self::V2));
        $this->assertRefused('not signed', '', '');
        $this->assertRefused('incomplete or was changed', $good, $this->pack($evil));
        $this->assertRefused('incomplete or was changed', $good, $this->pack(array_slice(self::V2, 0, 2)));
        $this->assertRefused('incomplete or was changed', $good, 'rubbish');
        $this->assertRefused('not signed', $this->release('1.1.0', ['../index.php' => 'x']), $this->pack(['../index.php' => 'x']));
        $this->assertRefused('not signed', $this->release('1.1.0', self::V2, ['package' => 'other/package']), $this->pack(self::V2));
    }

    public function testRefusesOldVersionsNewerPhpAndOptOut(): void
    {
        $this->assertRefused('Going back', $this->release('0.9.0', self::V2), $this->pack(self::V2));
        $this->assertRefused('needs PHP 99.0', $this->release('1.1.0', self::V2, ['php' => '99.0']), $this->pack(self::V2));
        $this->assertRefused('turned off', $this->release('1.1.0', self::V2), $this->pack(self::V2), $this->updater(false));
        $this->assertFalse($this->updater(false)->status()['can_update']);
    }

    public function testAFailureHalfwayPutsEverythingBack(): void
    {
        // A folder where a file has to go: replacing it fails after other files were replaced.
        $files = self::V2 + ['src/Zed.php' => '<?php // z'];
        mkdir("{$this->dir}/src/Zed.php");
        file_put_contents("{$this->dir}/src/Zed.php/keep", 'x');
        $this->assertRefused('left as it was', $this->release('1.1.0', $files), $this->pack($files));
    }

    public function testRemoteUpdatesSetting(): void
    {
        $this->assertTrue((new Config())->isRemoteUpdatesEnabled());
        $this->assertFalse((new Config(['remote_updates' => false]))->isRemoteUpdatesEnabled());
        putenv('WEBKERNELAI_REMOTE_UPDATES=false');
        $this->assertFalse((new Config())->isRemoteUpdatesEnabled());
        putenv('WEBKERNELAI_REMOTE_UPDATES=true');
        $this->assertTrue((new Config())->isRemoteUpdatesEnabled());
        putenv('WEBKERNELAI_REMOTE_UPDATES');
    }

    /** Fails when code changed after tools/sign-release.mjs was run. */
    public function testOurOwnReleaseIsSignedAndComplete(): void
    {
        $status = (new Updater())->status();
        $this->assertSame([RequestTelemetry::SDK_VERSION, 'ok', [], [], []], [$status['version'], $status['state'], $status['changed'], $status['missing'], $status['extra']]);
    }
}
