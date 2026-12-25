# Auditor guide

Start with the exact npm archive a consumer receives. Record its digest, the matching source revision and the host configuration in a copy of the [review worksheet](REVIEW-WORKSHEET.md). This guide describes the intended behavior and where to find supporting evidence. An independent reviewer decides whether the evidence is sufficient.

## Scope the review

| Area | Review here | Obtain from the integrating application |
| --- | --- | --- |
| Key ownership | Factory validation, ring binding, lifetime and cancellation | Where authorization starts and ends, key selection, relock, replacement and worker shutdown |
| Stored data | Context checks, metadata, file parts, record revisions and compatibility modes | Trusted object identity, accepted reader versions, cache policy and storage transactions |
| External calls | Shape and lifetime of factor requests and failure results | Provider implementation, authorization, response matching, revision selection and cancellation |
| Distribution | Public exports, compiled code, declarations, dependencies and examples | Exact resolved dependencies, bundler configuration and deployed artifact identity |

The service runs in the caller's JavaScript realm. Read the [security assumptions](SECURITY.md) before interpreting a passing test. Account recovery, device enrollment, transport authentication and application-specific access policy live outside this package.

## Reproduce the package

Start at the root of a clean source checkout. Record the commit and compare it with the revision supplied for review. Keep any received tarball outside `.release/` so the build cannot replace it. If you received a source archive, verify its digest separately and skip the Git commands.

```sh
git status --short
git rev-parse HEAD
node --version
npm --version
sha256sum package-lock.json
npm ci --ignore-scripts
npm test
npm run check:package
sha256sum .release/*.tgz
```

The source tests use the repository lockfile. The package check creates an isolated consumer, installs the tarball, checks its inventory and documentation links, compiles the examples and runs the tests against the installed exports. The consumer resolves its own dependencies. Use a working registry or a populated npm cache.

Compare the received and rebuilt archive digests. If they differ, compare the file lists and the contents of `package.json`, `src/`, `dist/` and the guides. Preserve both results in the [worksheet](REVIEW-WORKSHEET.md). The [release procedure](RELEASING.md) lists the evidence needed to reproduce a build.

## Trace the decisions

Each ID below corresponds to a row in the [worksheet](REVIEW-WORKSHEET.md). Follow the symbol in the linked source. Test names below are search terms in the **source checkout**. The tarball includes the public examples and sources. The complete tests and fixed samples travel in the source archive.

| ID | Decision and source | Observable evidence |
| --- | --- | --- |
| R01 | [`createDataCrypto`](src/index.ts) delegates key selection to [`createKeyring` and `importKey`](src/keyring.ts). [`bindKeyring`](src/aws.ts) binds one SDK ring. | `data.test.mjs` · `binary object IDs` checks byte ownership and handle interoperability. `scope.test.mjs` exercises the factory and supplied rings. Record the ordering setting and the writer and reader locales. |
| R02 | [`Codec.openText` and `verify`](src/codec.ts) check the domain, marker and supplied text fields. [`binaryContext`](src/service.ts) supplies the binary identity. | `data.test.mjs` · `typed strings`, `unmarked metadata rejects conflicting authenticated object fields` and `binary object IDs`. Record where the host obtained the expected fields. |
| R03 | [`snapshot`, `readMetadata` and `updateMetadata`](src/metadata.ts) separate application fields from storage fields. | `operations.test.mjs` · `rename preserves` and `metadata from an unmarked object`. Confirm the same content opens after a rename. |
| R04 | [`authorize` and `fileMask`](src/header.ts) prepare and limit the provider exchange. [`record`](src/records.ts) supplies the record request. | `data.test.mjs` · `file factors`. `operations.test.mjs` · `create and revise` and `provider failure`. Compare request fields with the [provider contract](DEVELOPER.md#factor-provider). |
| R05 | [`beginFile` and `transfer`](src/files.ts) track size, index, binding and finalization. | `data.test.mjs` · `one part at a time`, `empty files` and `detached buffer`. Check staging and publication separately in the host. |
| R06 | [`openFile`](src/files.ts) authenticates the selected part and verifies its expected length. [`transformHeader`](src/header.ts) handles the storage representation. | `data.test.mjs` · `multipart read in reverse order`. `unolock.test.mjs` exercises independently produced file samples. Record the binding setting of each writer. |
| R07 | [`encryptRecord` and `decryptRecord`](src/records.ts) select a revision format, use a fresh write nonce and return matching metadata. | `data.test.mjs` · `record revisions` and `saving an unmarked record`. Check host commit ordering and conflict handling with a selected revision. |
| R08 | [`openService` and `operation`](src/service.ts), [`run`](src/internal.ts), [`Codec.close`](src/codec.ts) and [`authorize`](src/header.ts) determine which work can still return. | `scope.test.mjs` checks class options and lifetime capture. `factor-lifetime.test.mjs` covers late replies and errors. `operations.test.mjs` covers independent and parent cancellation. |
| R09 | [`checkText`](src/internal.ts), [`Codec.checkWrite` and `Codec.open`](src/codec.ts) implement Unicode and byte order mark policy. | `scope.test.mjs` checks header fields. `leading-bytes.test.mjs` checks body behavior. Preserve the exact host setting alongside the sample results. |
| R10 | [`types.ts`](src/types.ts) defines the caller contract. Inspect the root, `/aws`, `/attachments`, `/proofs` and `/checksums` entry points in the installed package. | `test/api.ts`, `test/adapters.test.mjs`, [typed examples](test/examples.ts), `scripts/check-package.mjs` and the installed test run. Compare the installed SDK module identity in each realm. |
| R11 | [Attachment parts](src/attachments.ts) accept the caller’s key, IV descriptor and part index. Trace the [counter and reader policy](FORMAT.md#streamed-attachment-parts). | Tests in `test/adapters.test.mjs` cover key handoff, counter bounds, mismatched indices and explicit single-IV reads. Verify how the host associates each key and IV with the attachment. |

## Run a focused check

Build once from the source checkout. Each command exercises disposable material. Preserve test names, tool versions and the exit code. Use the full suite for the final evidence record.

```sh
npm run build
node --test test/adapters.test.mjs test/operations.test.mjs test/factor-lifetime.test.mjs
node --test test/leading-bytes.test.mjs test/scope.test.mjs test/unolock.test.mjs
node --test --test-name-pattern="multipart|record revisions|file factors" test/data.test.mjs
npm ls @aws-crypto/client-browser @aws-crypto/raw-aes-keyring-browser @aws-crypto/serialize @noble/hashes @smithy/util-base64 buffer
```

For locale coverage, repeat the [context ordering checks](COMPATIBILITY.md#context-ordering). For a browser integration, write in one locale and read the same stored bytes in another. Repeat in the opposite direction and include the deployed worker.

The fixed sample descriptions in `test/fixtures/README.md` identify producers and dependencies. A fixed read establishes compatibility with those specific bytes. A round trip checks agreement between the current writer and reader. Retain both forms of evidence.

## Evidence to request from the host

- Trace one scope from key selection through logout, relock and replacement. Include the page, each worker and any native recipient. Identify who actually calls `close()` or aborts the scope.
- Trace one accepted file revision from its authenticated metadata to the stored part sizes and selected range. Identify the source of the trusted size, type, index and space.
- Trace one record edit through authorization, revision selection, commit and cache invalidation. Include the application's behavior when another writer wins the commit.
- Record how the provider associates a response with an active request. Include its behavior when the selected revision changes during the request. Use synthetic identifiers and omit factor values.
- Identify every call site enabling `allowUnmarked`, disabling positional writes or consuming a leading byte order mark. Record which stored population requires that behavior.
- For a native handoff, distinguish worker preparation, native consumption and an end-to-end device transfer. Each needs its own result.

## Report the outcome

Use one disposition per row. “Observed” means the reviewer recorded the relevant source and result for this exact artifact. “Pending” identifies missing evidence. “Concern” should link a private report or an agreed issue reference. For “Outside scope”, name the responsible component. Keep a copy of the reviewed worksheet with the exact checksums. Follow [reporting guidance](SECURITY.md#reporting) for sensitive material.
