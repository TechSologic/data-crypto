# @techsologic/data-crypto

A TypeScript library for browser applications and workers. One `DataCrypto` instance uses one authorized keyring for text, binary objects, mutable records and immutable files. The application controls access, persistence and transport.

## Start here

| Goal | Read first | Keep nearby |
| --- | --- | --- |
| Review the package | [Auditor guide](AUDITOR-GUIDE.md) | [Review worksheet](REVIEW-WORKSHEET.md) and [security model](SECURITY.md) |
| Integrate a page or worker | [Developer guide](DEVELOPER.md) | [Public types](src/types.ts) and [compiled examples](test/examples.ts) |
| Trace key use and data flow | [Architecture and sequences](ARCHITECTURE.md) | [Storage formats](FORMAT.md) |
| Qualify existing data | [Compatibility and rollout](COMPATIBILITY.md) | [Format profiles](FORMAT.md#immutable-files) |
| Change or package the library | [Contributing](CONTRIBUTING.md) | [Release and verification](RELEASING.md) |

The source repository contains the full tests and fixture provenance. The npm package includes the guides, library sources, declarations and typed examples. Use the source archive for the test commands and packaging scripts. The [review map](AUDITOR-GUIDE.md#trace-the-decisions) pairs each decision with the source and relevant test names.

## Install a local build

This package is a private alpha. Build the dependency from its checkout with `npm ci --ignore-scripts` and `npm run check:package`. Install the verified tarball in the application. Replace the example path with the path to the checkout.

```sh
npm install --save-exact ../data-crypto/.release/techsologic-data-crypto-0.1.0-alpha.1.tgz @aws-crypto/client-browser@5.0.2
```

Use ESM in a secure browser context with Web Crypto. Configure the AWS browser SDK in both the page and its workers. For esbuild, include a shim module containing `export { Buffer } from 'buffer'` and set `inject: ['./shim.js']` and `define: { global: 'globalThis' }` in each browser build. The package does not modify globals. If your bundler requires direct dependencies for the shim, add `buffer@6.0.3` to the application.

## Open a scope

A host should bind the service inside its central crypto component. Give other code the narrowest operation it needs.

```ts
import { createDataCrypto, type DataOptions } from '@techsologic/data-crypto';

async function sealNote(key: CryptoKey, lifetime: AbortSignal, id: string, text: string) {
  const scope: DataOptions = { domain: 'Example', spaceId: 4, signal: lifetime };
  const opened = await createDataCrypto(scope, { name: 'collection:4', key });
  if (!opened.ok) return opened;
  const data = opened.value;
  try {
    return await data.encryptString(text, { type: 'note', id, spaceID: '4' });
  } finally {
    data.close();
  }
}
```

Supply a non-extractable AES-256-GCM key with both encrypt and decrypt usages, or 32 bytes owned by the caller. Keep the key name, domain and context stable across reads and writes. Use public identifiers in contexts. They are visible in the encrypted message.

A host that already owns an AWS raw AES keyring can use `bindKeyring(options, ring)` from `@techsologic/data-crypto/aws`. Use the same installed instance of the AWS browser client for both. The service never looks up another keyring.

## Choose an operation

| Data | Write | Read | Caller supplies |
| --- | --- | --- | --- |
| Text | `encryptString` | `decryptString` | Matching context fields. Omitting the context selects domain-only text. |
| Binary object | `encryptBinary` | `decryptBinary` | Object ID and complete bytes |
| Record | `createRecord`, then `encryptRecord` | `decryptRecord` | Reserved ID and serialized text. Revisions also require sealed metadata. |
| Application metadata | `updateMetadata` | `readMetadata` | Object ID, storage type and sealed metadata |
| Immutable file | `beginFile` | `openFile` | Reserved ID, storage type, plaintext byte count and optional pinned revision |

Every asynchronous operation returns `Result<T>`. Check `ok` before using `value`. A failure gives a short `reason`. An authorization lifetime can end through `options.signal` or `data.close()`. Stop using the service when `data.closed.aborted` becomes true. Pending factor requests return `closed` without waiting for the provider to finish. The provider should cancel its own work when it receives the abort signal.

Use a separate `AbortController` for a cancellable file transfer or record operation. Pass its `signal` on the file or record reference. This requires `AbortSignal.any`. Aborting it returns `closed` for that operation and its handles. Other operations on the service can continue. For a service-wide shutdown, use `data.close()` or abort the signal in `DataOptions`.

Text, record bodies, identifiers and context fields must be well-formed Unicode. Writes reject unpaired surrogates with `invalid-data`. Reads preserve a leading U+FEFF by default.

Set `consumeTextBOM: true` for applications that treat a leading U+FEFF as a byte order mark. This consumes one leading UTF-8 byte order mark on text and record reads, before the host decompresses or parses the result. The setting applies to every read in that scope, including new data. It cannot distinguish a literal leading U+FEFF from a byte order mark.

Use JSON objects for file and record metadata. Keep numeric values within JavaScript's precision and store large integer IDs as strings. The library snapshots application metadata before awaiting other work. Use `readMetadata` for application fields. Use `updateMetadata` to merge changes at the top level. A nested object supplied in a patch replaces that entire field. Both methods preserve the storage fields internally. Authorize these operations in the host because metadata access does not invoke the factor provider.

### Files

1. Reserve the ID and size. Pass ordinary JSON metadata to `beginFile`. The writer supplies its own `kek`, `kekv` and `cloudIntegrity` fields.
2. Await each `writer.encryptNext(bytes)`. Send one full `writer.partSize` of plaintext at a time, with exactly the remaining bytes for the last part. An empty file has one empty part.
3. Stage the returned ciphertext at its zero-based index. Retry storage with those same bytes. Once a part succeeds the writer has advanced.
4. Check `writer.finish()`, then persist its encrypted metadata and ciphertext lengths with the staged parts. The host must confirm storage and authorization before publishing. Close abandoned writers in a `finally` block.
5. Open the selected revision with `openFile(ref, encryptedMetadata)`. Pass complete ciphertext parts to `reader.decryptPart(index, bytes)` in any order. Slice authenticated plaintext in the host for range reads. Close the reader when finished.

### Records and factors

Use `createRecord` for a new ID. For an existing record, supply its matching encrypted metadata to `encryptRecord`. Store each returned pair together and use the host's revision check before replacing the previous pair. Compression and application serialization belong to the host.

```ts
import type { DataCrypto } from '@techsologic/data-crypto';

async function example(data: DataCrypto, id: string) {
  const created = await data.createRecord({ id }, 'first draft', { title: 'Journal' });
  if (!created.ok) return created;
  const ref = { id, encryptedMetadata: created.value.encryptedMetadata };
  const revised = await data.encryptRecord(ref, 'second draft');
  if (!revised.ok) return revised;
  return data.decryptRecord(
    { id, encryptedMetadata: revised.value.encryptedMetadata },
    revised.value.ciphertext,
  );
}
```

For known legacy records, `allowUnmarked: true` lets the host read metadata that only identifies the domain. Verify the record identity in the host before saving. The next successful `encryptRecord` binds that metadata to the supplied record context. Persist both returned fields together so the new revision opens with the default read settings.

File writes, version 4 file reads and factored records use `options.factor(request, signal)`. Authorize the request against the active scope and selected object, honor cancellation and return a canonical base64 string encoding 32 bytes. The provider must reproduce the factor for an authorized read of the corresponding stored data. Never substitute a local default when the service is unavailable.

## Build and verify

Use Node 22.12 or later with npm. Run these commands from the package root.

```sh
npm ci --ignore-scripts
npm test
npm run check:package
```

The first test run checks the TypeScript contract, stored samples and runtime behavior. The package check builds the tarball under `.release/`, checks its contents and installs it into an isolated consumer. That consumer compiles the examples, the TypeScript snippets in these guides and the public types, then repeats the runtime tests against the installed exports.

Tests use synthetic keys and local providers. Fixed reader samples and their provenance live in `test/fixtures` in the source repository. Keep them unchanged when extending the format. The Node test harness supplies a browser global for the SDK.

Licensed under [AGPL-3.0-only](LICENSE).
