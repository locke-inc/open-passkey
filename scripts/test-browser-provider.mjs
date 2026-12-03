#!/usr/bin/env node
// Build a clean, pinned copy of the actual extension with this authenticator.
// The original Browser checkout and its vendored package are never changed.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const source = process.env.LOCKE_BROWSER_SOURCE;
if (!source) throw new Error('Set LOCKE_BROWSER_SOURCE to a Locke Browser checkout with installed dependencies');
const revision = process.env.LOCKE_BROWSER_REVISION || 'b19ffff6ce9ba0422fb153aedac5f8164d24df1a';
const env = { ...process.env };
delete env.NODE_TLS_REJECT_UNAUTHORIZED;
function run(command, args, cwd = root) {
  execFileSync(command, args, { cwd, env, stdio: 'inherit' });
}
const stage = mkdtempSync(join(tmpdir(), 'open-passkey-browser-provider-'));
run('git', ['clone', '--shared', '--no-checkout', resolve(source), stage]);
run('git', ['checkout', '--detach', revision], stage);
// Explicitly reuse the caller's installed Browser toolchain; record that limit
// in the receipt. The extension sources themselves come from the clean commit.
symlinkSync(join(resolve(source), 'node_modules'), join(stage, 'node_modules'), 'dir');
run('npm', ['run', 'build', '--prefix', 'packages/authenticator-ts']);
const config = join(stage, 'webpack.config.ts');
const original = readFileSync(config, 'utf8');
if (!original.includes('  resolve: {')) throw new Error('Browser webpack seam changed; review integration before updating');
const candidate = join(root, 'packages/authenticator-ts/dist/index.js');
writeFileSync(config, original.replace('  resolve: {', `  resolve: {\n    alias: { "@open-passkey/authenticator": ${JSON.stringify(candidate)} },`));
run('npm', ['run', 'build', '--', '--configuration', 'development'], stage);
env.LOCKE_EXTENSION_PATH = join(stage, 'dist/browser');
run('npm', ['test', '--prefix', 'tests/browser-extension']);
const paths = ['src/features/passkeys/passkey.class.ts', 'src/features/passkeys/passkey.content.ts',
  'src/features/passkeys/interceptor.content.ts', 'src/features/passkeys/passkey-request-broker.ts'];
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const receipt = {
  browserRevision: revision,
  openPasskeyRevision: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
  candidateBundleSha256: sha256(readFileSync(candidate)),
  sourceHashes: Object.fromEntries(paths.map(path => [path, sha256(readFileSync(join(stage, path)))])),
  browserDependencyMode: 'reused installed toolchain from LOCKE_BROWSER_SOURCE',
  externalBoundaries: 'synthetic API/rollout responses and native fallback sentinel',
  extensionPath: env.LOCKE_EXTENSION_PATH,
};
writeFileSync(join(stage, 'provider-test-receipt.json'), JSON.stringify(receipt, null, 2) + '\n');
console.log(`Passed real extension integration; receipt: ${join(stage, 'provider-test-receipt.json')}`);
