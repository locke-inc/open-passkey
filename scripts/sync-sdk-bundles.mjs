// Build sdk-js first, then use --write to refresh checked-in browser bundles.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = new URL('../', import.meta.url);
const source = readFileSync(new URL('packages/sdk-js/dist/open-passkey.iife.js', root));
const targets = [
  'examples/aspnet/wwwroot/passkey.js',
  'examples/astro/public/passkey.js',
  'examples/axum/static/passkey.js',
  'examples/shared/passkey.js',
  'examples/spring/src/main/resources/static/passkey.js',
  'packages/server-wordpress/assets/passkey.js',
];
for (const target of targets) {
  const path = fileURLToPath(new URL(target, root));
  if (process.argv.includes('--write')) writeFileSync(path, source);
  if (!readFileSync(path).equals(source)) throw Error(`Stale SDK bundle: ${target}`);
}
console.log(`Verified ${targets.length} SDK bundles`);
