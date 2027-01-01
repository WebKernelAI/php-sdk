#!/usr/bin/env node
/**
 * Writes release.json: the signed list of files in this version. Run it after the last code change,
 * before tagging:
 *
 *   git add -A && node tools/sign-release.mjs && git add release.json
 *
 * Signs what is staged in git, because that is what people download. The key is read from
 * WEBKERNELAI_RELEASE_KEY or ~/.webkernelai/php-sdk-release-key.pem. Never commit it.
 */
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const git = (...args) => execFileSync('git', args, { cwd: root, maxBuffer: 64 * 1024 * 1024 });
const staged = (file) => git('show', `:${file}`).toString('utf8');
const key = readFileSync(process.env.WEBKERNELAI_RELEASE_KEY || path.join(homedir(), '.webkernelai', 'php-sdk-release-key.pem'));

const unstaged = git('status', '--porcelain', '--', 'src', 'bin', 'autoload.php', 'bootstrap.php', 'composer.json')
  .toString().split('\n').filter((line) => line && line[1] !== ' ');
if (unstaged.length) throw new Error(`Stage these changes first:\n${unstaged.join('\n')}`);

const publicKey = createPublicKey(key).export({ type: 'spki', format: 'pem' }).trim();
if (!staged('src/Update/Release.php').includes(publicKey)) throw new Error("The SDK doesn't know this key: sites would refuse the release.");

const files = {};
for (const file of git('ls-files', '--', 'autoload.php', 'bootstrap.php', 'bin', 'src').toString().trim().split('\n').sort()) {
  files[file] = createHash('sha256').update(staged(file).replaceAll('\r\n', '\n')).digest('hex');
}
const version = /SDK_VERSION\s*=\s*'([\d.]+)'/.exec(staged('src/Http/RequestTelemetry.php'))[1];
const php = JSON.parse(staged('composer.json')).require.php.replace(/[^\d.]/g, '');
const payload = JSON.stringify({ package: 'webkernelai/php-sdk', version, php, files });
writeFileSync(path.join(root, 'release.json'), `${JSON.stringify({ payload, signature: sign('sha256', Buffer.from(payload), key).toString('base64') }, null, 2)}\n`);
console.log(`release.json: ${version}, ${Object.keys(files).length} files, PHP ${php}+`);
