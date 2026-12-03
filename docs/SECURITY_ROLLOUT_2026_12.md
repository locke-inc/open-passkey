# Security release and inventory contract

Prepared 2026-12-03. Merging the library, publishing packages and deploying a
consumer are separate decisions. No production inventory or migration has run.
The encoding, vault and dependency corrections reached main through #104/#99.

## Deployment-owned exports

Each deployment owns its database schema, access controls and export procedure.
Open Passkey supplies only the offline classifier and its input contract.
Gateway's exporter and operational instructions live in
[Gateway PR #5](https://github.com/locke-inc/gateway/pull/5) and its
[Gateway runbook](https://github.com/locke-inc/gateway/blob/094443a26fed4d3d85c20f5bac50e54c6a9795f8/SECURITY_ROLLOUT.md).
Use that review build to export without merging/deploying Gateway. Gateway
main merges automatically deploy, so its draft PR remains held for inventory,
staging/recovery verification and an explicit rollout decision.

The classifier accepts a JSON array. Each record contains `credentialId` and
original base64url `publicKeyCose`, optionally `rpId`, `enrolledAt`,
`legacyCredentialFormat`, `enrollmentProvenance` and `verifierPolicy`.
Missing/null provenance does not enable legacy verification; missing/null policy
is reported unknown. Do not include private keys, PRF salts/output, vault values
or session secrets. Credential identifiers remain restricted metadata.

```sh
npm run build --prefix packages/core-ts
node tools/inventory-credentials.mjs credentials.json > credential-inventory.json
node --test tools/inventory-credentials.test.mjs
```

Reconcile counts per RP and original-byte hashes. Complete-key classifications
are valid ES256, standard AKP ML-DSA, evidenced historical format, and unknown.
A timestamp or numeric algorithm ID cannot establish historical provenance.
Keep an immutable original export and attach independently reviewed enrollment
revision/audit evidence to a separate copy before adding an exact annotation.
An inventory without actual deployed verifier-policy evidence remains partial.
Repeat/reconcile the export immediately before rollout.

## Consumer migration requirements

Adapters must retain original COSE bytes and trusted per-credential provenance
through Store/Get/GetByUser/Update. Never accept legacy metadata from ceremony
requests or infer it by relabeling key bytes. Unknown entries require an
investigation/recovery path before strict rollout. See
[algorithm migration](ALGORITHM_MIGRATION.md).

#103's immutable backup-eligibility safeguard is a software-authenticator
producer contract. [Go server PR #106](https://github.com/locke-inc/open-passkey/pull/106)
adds nullable stored BE/BS and enforcement of known enrollment BE after signature
verification. Historical nil remains unknown. This is scoped to Go, not a claim
about every language binding.

SDK consumers must remove remembered-unlock calls, require fresh successful PRF
before `client.vault()`, and call `client.lock()` immediately on local lock/logout
including network failure. Test reload with a valid session, historical cache
cleanup, retained references and in-flight reads. A consumer's separate caches,
provider recovery and deployed transport need independent review; SDK tests do
not certify those boundaries. See [PRF security](PRF_SECURITY.md).

New signature encodings do not change existing PRF/HKDF/AES keys. Re-enrollment
creates another credential-specific vault key, which may require authenticated
data transfer while the previous credential still works. Verify replacement
login before retiring the old credential. Keep deployment/version pins,
recovery rehearsals and canary evidence with the consuming application.

## Proposed versions and publication plan

Most manifests and root VERSION are 0.1.4; Angular is already 0.1.5. Propose a
coordinated **0.2.0** release for the breaking verifier/SDK correction, with
release candidates in registries that support prereleases. Go uses module-prefixed
tags. No package versions or tags are changed by this plan.

Update all affected manifests and internal dependency lower bounds together:
`^0.1.0`/`^0.1.4` may still resolve an older core or SDK. Shared servers must
require the corrected core; wrappers must require the corrected SDK. Coordinate
source vendoring and all checked-in browser bundles with their consumers.

Publish core/SDK/authenticator, shared servers, framework adapters and UI wrappers,
then deploy consumers independently. Validate tarballs/wheels/jars/crates in
clean registry-based consumers without sibling path replacements. Exercise
historical, standard, malformed-key and signed-extension cases against the
actual artifacts, and record artifact digests and SBOMs per ecosystem.

The v* tag workflow needs repair before release: npm builds without dependency
installation, VERSION is not checked against manifests/tag, Maven invokes a
`release` profile absent from the core POM, and publishing clones unpinned liboqs.
The shell script reports all registries published while most registry blocks
are commented out. Fix and dry-run these before creating a release tag.

## Dependency refresh evidence

Jackson 2.22.4 includes the stacked-tag CBOR DoS fix
([upstream advisory](https://github.com/FasterXML/jackson-dataformats-binary/security/advisories/GHSA-cjg7-h3pr-p927)).
Vitest 4.1.12 is aligned across core/authenticator/SDK/server/e2e, with refreshed
Vite/PostCSS/source-map-js/nanoid transitives. Watch/browser servers and CI are
relevant development-tool attack surfaces
([mocker advisory](https://github.com/vitest-dev/vitest/security/advisories/GHSA-qxg6-89mg-rqv8)).
CI audits development dependencies and runs on stacked PRs.

Angular 21 LTS uses TypeScript 5.9
([compatibility](https://angular.dev/reference/versions)). Library/example framework
packages are 21.2.27, CLI/build 21.2.31, ng-packagr 21.2.7, zone 0.16.3 and Jest 30
with jest-preset-angular 17.0.3. Peer support now starts at Angular 21. Tested
patched glob/minimatch/tar overrides cover upstream tool constraints; remove them
when upstream ranges are safe. Local audits, package tests/builds and the Angular
example build pass; use exact-head CI as the release gate.
