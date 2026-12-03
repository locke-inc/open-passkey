import { test, expect, chromium, type Page } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';
import { verifyRegistration, verifyAuthentication } from '@open-passkey/core';

// This suite intentionally requires a real, built extension. Missing inputs fail
// instead of turning library-only protocol tests into browser coverage claims.
const extensionPath = process.env.LOCKE_EXTENSION_PATH;
if (!extensionPath) throw new Error('Set LOCKE_EXTENSION_PATH to the built Locke Browser development extension');
const manifest = JSON.parse(readFileSync(resolve(extensionPath, 'manifest.json'), 'utf8'));
if (!manifest.background?.service_worker) throw new Error('Expected the real MV3 extension');
const origin = 'https://login.example.com';
const rpId = 'example.com';
const challenge = () => randomBytes(32).toString('base64url');

// Use an actual mouse click through CDP because the production chooser uses a
// closed shadow root. Do not replace the chooser or its account selection.
async function choose(page: Page, name: string) {
  await expect(page.locator('#locke-passkey-chooser-host')).toBeVisible();
  const cdp = await page.context().newCDPSession(page);
  try {
    const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true });
    const text = (n: any): string => (n.nodeValue || '') + (n.children || []).map(text).join('');
    const find = (n: any): any => {
      if (n.attributes?.some((a: string, i: number) => a === 'class' && n.attributes[i + 1] === 'item') && text(n).includes(name)) return n;
      for (const child of [...(n.children || []), ...(n.shadowRoots || [])]) {
        const found = find(child); if (found) return found;
      }
    };
    const item = find(root);
    expect(item, `chooser item for ${name}`).toBeTruthy();
    const { model } = await cdp.send('DOM.getBoxModel', { nodeId: item.nodeId });
    await page.mouse.click((model.border[0] + model.border[4]) / 2, (model.border[1] + model.border[5]) / 2);
  } finally { await cdp.detach(); }
}

test('navigator invokes the real provider, selects the second identity and never fabricates UV', async () => {
  const context = await chromium.launchPersistentContext('', {
    channel: 'chromium', headless: true,
    args: [`--disable-extensions-except=${resolve(extensionPath!)}`, `--load-extension=${resolve(extensionPath!)}`, '--no-sandbox'],
  });
  try {
    const sw = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
    await expect.poll(() => sw.evaluate(async () => 'product_rollout_browser_extension' in await chrome.storage.local.get('product_rollout_browser_extension'))).toBe(true);
    await sw.evaluate(async () => {
      const state = globalThis as any;
      state.providerTestWrites = [];
      state.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/products/browser-extension/rollout')) {
          return new Response(JSON.stringify({ productId: 'browser-extension', revision: 1,
            flags: { external_passkey_provider: { enabled: true, allowlist: ['example.com'], denylist: [] } } }));
        }
        if (url.endsWith('/secret') && init?.method === 'PUT') {
          state.providerTestWrites.push(JSON.parse(String(init.body)));
          return new Response('{}', { status: 200 });
        }
        return new Response('[]', { status: 200 });
      };
      // Synthetic account/session only. Storage encryption, provider, broker,
      // content bridge, chooser and WebCrypto are the production implementations.
      await chrome.storage.local.set({ accounts: [], symmetric_key: btoa(String.fromCharCode(...new Uint8Array(32))),
        jwt: `test.${btoa(JSON.stringify({ sub: 'provider-test', exp: 4102444800 }))}.test`,
        nofa_settings: { enabled: true },
        product_rollout_browser_extension: { enabled: true, allowlist: ['example.com'], denylist: [], revision: 1, expiresAt: Date.now() + 25000 } });
    });
    await sw.evaluate(() => chrome.alarms.create('browser-product-rollout', { when: Date.now() + 50 }));
    await expect.poll(() => sw.evaluate(async () => (await chrome.storage.local.get('product_rollout_browser_extension')).product_rollout_browser_extension?.enabled)).toBe(true);
    const page = await context.newPage();
    await page.addInitScript(() => {
      const state = window as any;
      state.nativeCalls = [];
      navigator.credentials.create = async () => { state.nativeCalls.push('create'); return null; };
      navigator.credentials.get = async () => { state.nativeCalls.push('get'); return null; };
      state.nativeCreate = navigator.credentials.create;
    });
    await page.route(`${origin}/**`, route => route.fulfill({ contentType: 'text/html', body: '<h1>Provider integration RP</h1>' }));
    await page.goto(origin);
    await expect.poll(() => page.evaluate(() => document.documentElement.dataset.lockePasskeyState)).toBe('idle');
    await expect.poll(() => page.evaluate(() => navigator.credentials.create !== (window as any).nativeCreate)).toBe(true);

    async function register(name: string, userId: number) {
      const expectedChallenge = challenge();
      await page.evaluate(({ name, userId, expectedChallenge }) => {
        const s = window as any; s.finished = false; s.result = null; s.error = null;
        s.pending = navigator.credentials.create({ publicKey: {
          challenge: Uint8Array.from(atob(expectedChallenge.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)),
          rp: { id: 'example.com', name: 'Provider test' }, user: { id: new Uint8Array([userId]), name, displayName: name },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }], authenticatorSelection: { userVerification: 'discouraged' },
        } }).then((c: any) => { s.result = c?.toJSON(); s.finished = true; })
          .catch((e: Error) => { s.error = e.message; s.finished = true; });
      }, { name, userId, expectedChallenge });
      await choose(page, name);
      await expect.poll(() => page.evaluate(() => (window as any).finished)).toBe(true);
      const result = await page.evaluate(() => ({ result: (window as any).result, error: (window as any).error }));
      expect(result.error).toBeNull(); expect(result.result).toBeTruthy();
      const registered = verifyRegistration({ rpId, expectedOrigin: origin, expectedChallenge,
        clientDataJSON: result.result.response.clientDataJSON, attestationObject: result.result.response.attestationObject });
      expect(registered.flags & 1).toBe(1); expect(registered.flags & 4).toBe(0);
      return { id: result.result.id, key: registered.publicKeyCose };
    }
    const ada = await register('ada@example.com', 1);
    const grace = await register('grace@example.com', 2);
    expect(ada.id).not.toBe(grace.id);

    async function startGet(uv: 'discouraged' | 'required', allowedId?: string) {
      const expectedChallenge = challenge();
      await page.evaluate(({ uv, allowedId, expectedChallenge }) => {
        const s = window as any; s.finished = false; s.result = null; s.error = null;
        const bytes = (x: string) => Uint8Array.from(atob(x.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
        s.pending = navigator.credentials.get({ publicKey: { rpId: 'example.com', challenge: bytes(expectedChallenge), userVerification: uv,
          ...(allowedId ? { allowCredentials: [{ type: 'public-key', id: bytes(allowedId) }] } : {}) } })
          .then((c: any) => { s.result = c?.toJSON(); s.finished = true; })
          .catch((e: Error) => { s.error = e.message; s.finished = true; });
      }, { uv, allowedId, expectedChallenge });
      return expectedChallenge;
    }
    const expectedChallenge = await startGet('discouraged');
    await expect(page.locator('#locke-passkey-chooser-host')).toBeVisible();
    expect(await page.evaluate(() => (window as any).finished)).toBe(false);
    await choose(page, 'grace@example.com');
    await expect.poll(() => page.evaluate(() => (window as any).finished)).toBe(true);
    const assertion = await page.evaluate(() => (window as any).result);
    expect(assertion.id).toBe(grace.id);
    const verified = verifyAuthentication({ rpId, expectedOrigin: origin, expectedChallenge,
      storedPublicKeyCose: grace.key, storedSignCount: 0, ...assertion.response });
    expect(verified.flags & 1).toBe(1); expect(verified.flags & 4).toBe(0); expect(verified.signCount).toBe(0);
    expect(await page.evaluate(() => (window as any).nativeCalls)).toEqual([]);

    const writesBeforeRequired = await sw.evaluate(() => (globalThis as any).providerTestWrites.length);
    expect(writesBeforeRequired).toBe(3); // two registrations and one authenticated counter update
    await startGet('required', grace.id);
    await expect.poll(() => page.evaluate(() => (window as any).finished)).toBe(true);
    expect(await page.evaluate(() => (window as any).result)).toBeUndefined();
    expect(await page.evaluate(() => (window as any).nativeCalls)).toEqual(['get']);
    await expect(page.locator('#locke-passkey-chooser-host')).toHaveCount(0);
    expect(await sw.evaluate(() => (globalThis as any).providerTestWrites.length)).toBe(writesBeforeRequired);
  } finally { await context.close(); }
});
