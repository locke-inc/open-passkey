# Security rollout and release readiness

Prepared 2026-12-03. Merge, registry publication, downstream rebuild and production
deployment are separate decisions. No production inventory or migration has run.
The owner confirmed no trusted credential export exists yet. Dependency
corrections in this plan reached main with merged #99; PR #105 now contains the
inventory tooling and rollout plan only.

## Evidence and inventory

PR #104 head `cdb2d642` corrects encoding, strict parsing and SDK vault release.
Its original SDK Node-types fix passed CI at `29947194`; that run then failed
Rust's real audit on crypto-bigint 0.5.5 (RUSTSEC-2026-0387), and Python 3.10's
audit-tool dependency filelock 4.1.0. The repair upgrades RustCrypto together
(p256 0.14, ecdsa 0.17, elliptic-curve >=0.14.3, Rust >=1.87) and runs patched
audit tooling on Python 3.12 while scanning each original test environment.
Neither audit is suppressed. Refer to the exact-head GitHub checks for the
current merge decision, including Ruby/Rails and end-to-end tests.

Gateway source review, refreshed against main `4f0b68f`: `postgres/credentials.go` stores/loads COSE bytes but
does not round-trip `LegacyCredentialFormat`, enrollment provenance or backup
eligibility. `postgres/migrate.go` has no columns for those fields. Its ordinary
CSV exporter omits COSE bytes, so that CSV cannot classify keys. Timestamp or
numeric algorithm ID alone is insufficient evidence for legacy enablement.

An operator with read-only Gateway database access should:

1. Record database/tenant scope, UTC snapshot time, deployed Gateway image and
   verifier source/toolchain revisions, enrollment deployments and the export's
   total row count. Retain backups and original key bytes.
2. Configure a read-only PostgreSQL service named `gateway-inventory` outside the
   repository. Export with the supplied SQL, which takes a consistent read-only
   snapshot, emits one JSON array and excludes user names, PRF salts, secrets,
   vault contents and sessions. Treat credential identifiers as restricted data.

   ```sh
   umask 077
   PGSERVICE=gateway-inventory psql -XqAt -v ON_ERROR_STOP=1 \
     -f tools/export-gateway-credential-inventory.sql > gateway-credentials.json
   npm run build --prefix packages/core-ts
   node tools/inventory-credentials.mjs gateway-credentials.json > gateway-inventory.json
   ```

3. Reconcile input/output counts per RP and original-byte hashes. Classify
   complete keys: valid ES256, standard AKP ML-DSA, evidenced historical format,
   malformed or unknown. The export deliberately leaves provenance and verifier
   policy unknown. Independently verify deployed policy and attach enrollment
   revision/audit evidence before setting either exact legacy annotation. Keep
   an immutable copy of the initial export; classify an annotated copy separately.
4. Produce a restricted action list per RP and aggregate counts for release
   review. Unknown records require investigation/recovery; never bulk-annotate
   `-49` or `-52`. Neither format detection nor metadata proves PQ protection.
5. Re-run immediately before rollout and reconcile registrations added since
   the first snapshot. An inventory with no deployed policy evidence is partial.

## Gateway and application prerequisites

Before rebuilding Gateway from this workspace, add a reviewed database migration
and adapter tests for nullable trusted per-credential provenance. Defaults must
remain absent; metadata must never come from register/login request bodies.
Store/Get/GetByUser/Update must retain the metadata and original COSE bytes.
The merged Go server does not yet persist/check stored backup eligibility; #103's
immutable-BE check is a software-authenticator producer contract. A separate
Go server follow-up and Gateway field can pin verified registration BE and reject
later changes. Keep historical unknown values nullable; do not infer provenance
or historical backup state from a numeric algorithm ID.

Gateway main `4f0b68f` now replaces both Open Passkey modules with checked-in
`third_party` snapshots. The earlier local checkout used sibling paths; that
observation is superseded by the remote refresh. Its `build/dependencies.env`
and source manifest pin the shipped verifier independently of npm releases.
Update/review the snapshot and SDK digests together and build with patched Go.
Gateway's `.github/workflows/deploy.yml` deploys after a successful push to
main: **merging its rollout PR triggers deployment**. Keep that PR draft until
the inventory, staging/recovery checks and owner rollout decision are complete.

Gateway's `public/index.html` still invokes `vault.persistKey()` after login and
`Vault.restore()` with an existing session. `public/passkey.js` is an older SDK.
Replace remembered unlock with fresh PRF authentication and `client.vault()`;
remove persistence calls, call `client.lock()` immediately on lock/logout even
if networking fails, and keep signed-in/session state separate from unlocked
vault state. Publish the new bundle and cache invalidation together. Test real
IndexedDB legacy cache cleanup, stale references, page reload and failed logout.
An already-signed-in session must not silently regain vault access.

Armory has its own PRF/auto-login/key caches; SDK tests do not certify that app.
Its integration, backup/recovery and deployed transport evidence need a separate
review. This repository does not migrate Armory caches or OIDC signing keys.

## Versions and publication plan

Most manifests and root VERSION are 0.1.4; Angular is already 0.1.5. Use a
coordinated **0.2.0** release for the breaking verifier/SDK correction. Prepare
0.2.0 release candidates first in registries that support prereleases; Go uses
module-prefixed tags. Do not publish or move tags as part of a merge.

Update every affected language/package manifest and internal dependency lower
bound in one reviewed release change: `^0.1.0`/`^0.1.4` may still resolve an old
verifier or SDK. Server adapters must require the corrected core; UI wrappers
must require the corrected SDK. Coordinate source vendoring, including Browser's
separate `vendor/open-passkey-authenticator`, and all checked-in browser bundles.

Publication order is core/SDK/authenticator, shared servers, framework adapters
and UI wrappers, then downstream applications. Validate package tarballs/wheels/
jars/crates in clean consumers using registry dependencies without sibling path
replacements. Run historical, standard, malformed-key and signed-extension cases
against those artifacts. Record artifact digests and SBOMs per ecosystem.

The current v* tag workflow is not release-ready: npm builds without installing
dependencies, VERSION is not checked against manifests/tag, Maven invokes a
`release` profile absent from the current core POM, and the publishing liboqs
clone is unpinned. The script reports all registries published while most
registry blocks are commented out. Fix and dry-run these before any release
tag. Registry publication requires its own explicit release action.

## Deployment acceptance and rollback

Use a staging copy of the inventory and representative synthetic vaults. Verify
old ES256 login, correctly evidenced legacy login, unknown/default rejection,
standard re-enrollment, new credential login, PRF vault decryption and explicit
local lock. Confirm original bytes survive adapter round trips. New passkey
signatures do not change existing PRF or HKDF/AES keys; re-enrollment creates a
different credential-specific vault key and may require authenticated data
transfer while the old credential still works.

Canary one RP/cohort after recovery rehearsals. Watch registration/login failures
by format and verifier error, vault unlock failures and version adoption without
logging secrets. Expand only after the agreed window and owner review. Hold
deployments independently from merging and publishing. Preserve schema/data
backups and a pinned previous artifact; rollback must not re-enable remembered
unlock or silently weaken strict parsing. Keep legacy annotations only for the
bounded migration window and remove them after verified replacement login.

## Dependency refresh evidence

Jackson is pinned to the supported 2.22.4 patch line, including the stacked-tag
CBOR DoS fix ([upstream advisory](https://github.com/FasterXML/jackson-dataformats-binary/security/advisories/GHSA-cjg7-h3pr-p927)).
Vitest is 4.1.12 across core, authenticator, SDK, server and e2e; refreshed locks
also remove vulnerable Vite/PostCSS/source-map-js/nanoid releases. These tools
are development dependencies, but watch/browser servers and CI remain relevant
attack surfaces ([mocker advisory](https://github.com/vitest-dev/vitest/security/advisories/GHSA-qxg6-89mg-rqv8)).
CI now audits development dependencies and triggers on stacked PRs too.

Angular 21 is a supported LTS line and uses TypeScript 5.9, not TypeScript 6
([compatibility](https://angular.dev/reference/versions)). Library and example
framework packages are 21.2.27, CLI/build 21.2.31, ng-packagr 21.2.7, zone 0.16.3,
and Jest 30 with jest-preset-angular 17.0.3. Peer support is now Angular 21; this
is part of the planned breaking release. Upstream Jest/CLI trees still constrain
vulnerable glob/minimatch majors (and CLI tar), so explicit patched overrides
are tested with Jest, ng-packagr and the example production build. Remove them
once upstream ranges are safe. Package and example locks are committed for
clean CI installs. Local full audits report zero findings for these trees.
