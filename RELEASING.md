# Release and verification procedure

This repository produces a private npm candidate. `package.json` carries `private: true`. The checked-in CI workflow installs, tests and verifies the package on Node 22 and 24. It has read-only repository permissions and no publication job. Pushing a tag alone cannot publish this package.

## Prepare an evidence set

Record the commit, exact tool versions, dependency lockfile digest and intended consumers. Build in a clean checkout. Store any received package or previous evidence outside the output directory.

```sh
git status --short
git rev-parse HEAD
node --version
npm --version
sha256sum package-lock.json
npm ci --ignore-scripts
npm test
npm run check:package
```

Use an equivalent SHA-256 tool when necessary. If the source arrived in an archive without Git metadata, use its recorded revision and verify its checksum against the release record.

## Inspect the candidate

The check writes a versioned archive under `.release/` and prints npm's integrity value. These commands assume a clean output directory containing one candidate.

```sh
tar -tzf .release/*.tgz
sha256sum .release/*.tgz
npm ls @aws-crypto/client-browser @aws-crypto/raw-aes-keyring-browser @smithy/util-base64 buffer
```

Run the [locale checks](COMPATIBILITY.md#context-ordering) on the same checkout. Record the effective locales and any additional browser and worker results.

Compare the archive with the explicit inventory in `scripts/check-package.mjs`. The two public entry points must have JavaScript and declaration targets. Review all shipped source modules, guides, the license and typed example. Keep the full test suite in the repository. Store verification records separately. Exclude machine-specific configuration from distributed artifacts.

The check installs a copy of the archive in an isolated consumer with lifecycle scripts disabled. It compiles the public examples, checks negative type assertions and runs the test cases against the installed exports. This provides different evidence from a source build. It does not exercise a deployed host or the native recipient.

## Record and hand off

- Preserve the exact archive, source revision, source archive, lockfile digest, package digest, tool versions and observed results. Identify the platform and whether each observation came from a source build, an installed package or a host.
- Include the [review worksheet](REVIEW-WORKSHEET.md). Keep pending host checks and open concerns visible. Record the effects on compatible readers and any proposed writer change.
- Rebuild independently where practical. If an archive digest changes, compare its contents. A documentation change can change a tarball digest even with identical application modules. Preserve both identities and use distinct evidence directories.
- Convey the expected digest through a trusted channel. A checksum beside a download permits a consistency check. It does not identify who produced the file.

## Public release readiness

Before a public release, agree on a version, source repository, release authority and private reporting route. Review the license, dependency tree, public documentation, review outcomes, consumer compatibility and outstanding platform checks. A public publishing workflow and its authorization would require a separate reviewed change. No npm credentials are needed to run the local package checks.

## Reverting a candidate

Retain the last accepted artifact and its evidence. Before reverting a consumer, check whether it can read every format written since the change. If that has not been demonstrated, pause affected writes and keep a compatible reader available. Preserve committed data and matching metadata. Consult [rollback guidance](COMPATIBILITY.md#rollback) before changing a storage policy.
