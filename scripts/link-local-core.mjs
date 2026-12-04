// Source CI must exercise this revision's core with its server. Do not rewrite
// publishable dependency declarations or rely on npm installing an unpublished
// package over the registry version (npm's edgesOut bug affects that operation).
import { existsSync, mkdirSync, rmSync, symlinkSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const core = fileURLToPath(new URL('../packages/core-ts/', import.meta.url));
if (!existsSync(new URL('../packages/core-ts/dist/index.js', import.meta.url))) {
  throw new Error('Build packages/core-ts before linking the source server');
}
const scope = fileURLToPath(new URL('../packages/server-ts/node_modules/@open-passkey/', import.meta.url));
const target = fileURLToPath(new URL('../packages/server-ts/node_modules/@open-passkey/core', import.meta.url));
mkdirSync(scope, { recursive: true });
rmSync(target, { recursive: true, force: true });
symlinkSync(core, target, 'dir');
