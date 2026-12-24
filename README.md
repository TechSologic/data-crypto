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

## Install

The beta channel is `next`. Install an exact version for reproducible builds.

```sh
npm install --save-exact @techsologic/data-crypto@next @aws-crypto/client-browser@5.0.2
```

### Install a local build

From a clean source checkout, [build and verify](#build-and-verify) the package. In the consuming application, install the resulting tarball and the exact AWS browser peer. Adjust the checkout path if necessary.

```sh
npm install --save-exact ../data-crypto/.release/techsologic-data-crypto-0.1.0-beta.3.tgz @aws-crypto/client-browser@5.0.2
```

Use ESM in a secure browser context with Web Crypto. Follow the [page and worker setup](DEVELOPER.md#configure-the-browser-build) for the SDK and buffer shim. The package includes these guides, sources, declarations and typed examples. The full tests and fixture provenance live in the source checkout.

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

The [keyring factory](src/keyring.ts) orders context names by UTF-8 bytes so readers in different locales agree. A host that already owns an AWS raw AES keyring can use `bindKeyring(options, ring)` from `@techsologic/data-crypto/aws`. Use the same installed instance of the AWS browser client for both. Binding preserves the ring's ordering. Check [context ordering](COMPATIBILITY.md#context-ordering) before changing the ring used for stored data.

## Choose an operation

| Data | Write | Read | Caller supplies |
| --- | --- | --- | --- |
| Text | `encryptString` | `decryptString` | Matching context fields. Omitting the context selects domain-only text. |
| Binary object | `encryptBinary` | `decryptBinary` | Object ID and complete bytes |
| Record | `createRecord`, then `encryptRecord` | `decryptRecord` | Reserved ID and serialized text. Revisions also require sealed metadata. |
| Application metadata | `updateMetadata` | `readMetadata` | Object ID, storage type and sealed metadata |
| Immutable file | `beginFile` | `openFile` | Reserved ID, storage type, plaintext byte count and optional pinned revision |

Every asynchronous operation returns `Result<T>`. Check `ok` before using `value`. A failure gives a short `reason`. An authorization lifetime can end through `options.signal` or `data.close()`. Stop using the service when `data.closed.aborted` becomes true. Pending factor requests return `closed` without waiting for the provider to finish. The provider should cancel its own work when it receives the abort signal.

For independent file or record cancellation, pass a signal on the reference. See [cancellation and failure](DEVELOPER.md#cancellation-and-failure) and [failure handling](SECURITY.md#failure-handling).

Text and record bodies preserve a leading U+FEFF by default. Writes reject unpaired surrogates and leading U+FEFF in header fields. Before choosing `consumeTextBOM`, `allowUnmarked` or `bindFileParts`, check the [reader settings](COMPATIBILITY.md#settings-that-affect-readers) for every supported client.

Use `readMetadata` and `updateMetadata` for JSON application fields. Updates merge top-level fields and preserve internal storage fields. Authorize metadata operations separately in the host. They do not request a content factor.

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

## Additional integration points

Use the root service for sealed metadata. For a host that already authenticates and persists storage fields, see [keyring adapters](DEVELOPER.md#keyring-adapters). The [architecture guide](ARCHITECTURE.md#storage-and-transfer-boundaries) describes the native recipient, cache authentication, attachment and signed JSON interfaces. Review their [trust requirements](SECURITY.md#integration-requirements) before enabling them.
