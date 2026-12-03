# Real Browser provider integration

`tests/e2e/reference-rp.*` verifies protocol behavior with the software
authenticator and its own selector. It does **not** test the Browser extension.

This suite loads the complete built MV3 extension in isolated Chromium, calls
`navigator.credentials.create/get`, clicks the production closed-shadow chooser,
and independently verifies registrations and assertions through the strict core.
It registers two identities, chooses the second (not array order), checks UP and
absence of fabricated UV, verifies zero counters from the candidate authenticator,
and checks native fallback/no writes for required verification. It leaves API and
rollout network boundaries synthetic, and replaces native methods with a sentinel
so fallback is observable without OS dialogs. Real API/cloud recovery/native UV
authenticators, other browsers and production rollout remain outside its coverage.

Browser is a private repository, unavailable to this public repository's default
PR token. Public CI runs the reference RP and cross-language tests. The real
extension suite must run in an authorized workspace; absence of extension input
fails rather than silently skipping. Do not label protocol-only CI as extension
coverage.

Install dependencies and Chromium, then run the wrapper against an existing
Browser checkout with installed build dependencies:

```sh
npm ci --prefix packages/core-ts
npm run build --prefix packages/core-ts
npm ci --prefix packages/authenticator-ts
npm ci --prefix tests/browser-extension
npx --prefix tests/browser-extension playwright install chromium
LOCKE_BROWSER_SOURCE=/path/to/browser node scripts/test-browser-provider.mjs
```

The wrapper clones clean Browser revision
`b19ffff6ce9ba0422fb153aedac5f8164d24df1a` into a temporary directory, reuses
that checkout's installed toolchain, aliases only the authenticator package to
the candidate compiled package, builds the full development extension and runs
the test. It never modifies the source checkout. `LOCKE_BROWSER_REVISION` selects
another reviewed revision. It writes a receipt with source hashes, revisions,
candidate digest and dependency-reuse limitation. For an already built candidate
extension, set `LOCKE_EXTENSION_PATH` and run `npm test` here directly.
