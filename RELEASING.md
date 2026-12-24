# Release and verification procedure

The [GitHub repository](https://github.com/TechSologic/data-crypto) is the source of `@techsologic/data-crypto`. A push to a matching `v` tag starts the [release workflow](https://github.com/TechSologic/data-crypto/actions/workflows/release.yml). Prereleases use `next`. Stable versions use `latest`. A manual run validates the package without publishing.

## Prepare an evidence set

Record the commit, exact tool versions, dependency lockfile digest and intended consumers. Build in a clean checkout. Store any received package or previous evidence outside the output directory.

```sh
git status --short
git rev-parse HEAD
node --version
npm --version
sha256sum package-lock.json
npm ci --ignore-scripts
npm run test:release
npm test
npm run check:package
```

Use an equivalent SHA-256 tool when necessary. If the source arrived in an archive without Git metadata, use its recorded revision and verify its checksum against the release record.

## Inspect the candidate

The check writes a versioned archive under `.release/` and prints npm's integrity value. These commands assume a clean output directory containing one candidate.

```sh
tar -tzf .release/*.tgz
sha256sum .release/*.tgz
npm ls @aws-crypto/client-browser @aws-crypto/raw-aes-keyring-browser @aws-crypto/serialize @noble/hashes @smithy/util-base64 buffer
```

Run the [locale checks](COMPATIBILITY.md#context-ordering) on the same checkout. Record the effective locales and any additional browser and worker results.

Compare the archive with the explicit inventory in `scripts/check-package.mjs`. Every public entry point must have JavaScript and declaration targets. Review all shipped source modules, guides, the license and typed example. Keep the full test suite in the repository. Store verification records separately. Exclude machine-specific configuration from distributed artifacts.

The check installs a copy of the archive in an isolated consumer with lifecycle scripts disabled. It compiles the public examples, checks negative type assertions and runs the test cases against the installed exports. This provides different evidence from a source build. It does not exercise a deployed host or the native recipient.

## Record and hand off

- Preserve the exact archive, source revision, source archive, lockfile digest, package digest, tool versions and observed results. Identify the platform and whether each observation came from a source build, an installed package or a host.
- Include the [review worksheet](REVIEW-WORKSHEET.md). Keep pending host checks and open concerns visible. Record the effects on compatible readers and any proposed writer change.
- Rebuild independently where practical. If an archive digest changes, compare its contents. A documentation change can change a tarball digest even with identical application modules. Preserve both identities and use distinct evidence directories.
- Convey the expected digest through a trusted channel. A checksum beside a download permits a consistency check. It does not identify who produced the file.

## Publish from a tag

1. Update the version in the manifest and lockfile together. Commit the reviewed changes and check the [CI results](https://github.com/TechSologic/data-crypto/actions/workflows/ci.yml) for that exact commit.
2. Restrict the `npm` GitHub environment to release tags matching `v*`. Configure npm trusted publishing for `TechSologic/data-crypto`, workflow `release.yml` and environment `npm`. Set the repository variable `NPM_PUBLISH_ENABLED` to `true` when ready. An unset variable keeps the workflow in validation mode.
3. Push the matching version tag on the approved commit. The workflow verifies the package identity, lockfile and tag, exercises the locale matrix, and checks a consumer installed from the archive. It hands that archive and its SHA-256 to the publication job.
4. The publication job checks that the public source tag resolves to the build commit and verifies the downloaded archive digest. It publishes with provenance using GitHub Actions OIDC.
5. Compare the registry tarball with the verified archive and check the distribution tag. Install the exact registry version in a clean consumer and verify dependency signatures and provenance.

For the initial `0.1.0-beta.1` publication only, the workflow also supports a protected environment secret named `NPM_BOOTSTRAP_TOKEN`. Enable it with the repository variable `NPM_BOOTSTRAP_ENABLED=true` only for that tag. Remove the secret, revoke the temporary token and disable the bootstrap variable after publication. All subsequent versions use trusted publishing. Keep credentials out of source, local evidence and logs.

Use the actual version from the release checkout for the registry comparison.

```sh
version=$(node -p 'require("./package.json").version')
npm view "@techsologic/data-crypto@$version" dist.integrity
npm view @techsologic/data-crypto dist-tags
mkdir -p .release/registry
file=$(npm pack "@techsologic/data-crypto@$version" --silent --ignore-scripts --pack-destination .release/registry)
cmp ".release/$file" ".release/registry/$file"
```

If the archive or distribution tag differs, stop the rollout and preserve the evidence. A published version is immutable. Use a new version for a correction.

## Reverting a candidate

Retain the last accepted artifact and its evidence. Before reverting a consumer, check whether it can read every format written since the change. If that has not been demonstrated, pause affected writes and keep a compatible reader available. Preserve committed data and matching metadata. Consult [rollback guidance](COMPATIBILITY.md#rollback) before changing a storage policy.
