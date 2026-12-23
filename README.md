# @techsologic/data-crypto

Private TypeScript alpha for browser applications and workers. One `DataCrypto` instance uses one authorized keyring for text, binary objects, mutable records and immutable files. The application controls access, persistence and transport.

- [Public types](src/types.ts) define the service, results and file handles.
- [Storage formats](FORMAT.md) describes what readers accept and writers produce.
- [Security and review guide](SECURITY.md) explains key ownership, boundaries and limits.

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
| Record revision | `encryptRecord` | `decryptRecord` | ID, sealed metadata and serialized text or ciphertext |
| Immutable file | `beginFile` | `openFile` | Reserved ID, storage type, plaintext byte count and optional pinned revision |

Every asynchronous operation returns `Result<T>`. Check `ok` before using `value`. A failure gives a short `reason`. An authorization lifetime can end through `options.signal` or `data.close()`. Stop using the service when `data.closed.aborted` becomes true. Pending factor requests return `closed` without waiting for the provider to finish. The provider should cancel its own work when it receives the abort signal.

Text and record bodies must be well-formed Unicode. Writes reject unpaired surrogates with `invalid-data`. Reads preserve a leading U+FEFF by default.

Set `consumeTextBOM: true` for applications that treat a leading U+FEFF as a byte order mark. This consumes one leading UTF-8 byte order mark on text and record reads, before the host decompresses or parses the result. The setting applies to every read in that scope, including new data. It cannot distinguish a literal leading U+FEFF from a byte order mark.

Use JSON objects for file and record metadata. Keep numeric values within JavaScript's precision and store large integer IDs as strings. The file writer takes a JSON snapshot before requesting a factor.

### Files

1. Reserve the ID and size. Pass ordinary JSON metadata to `beginFile`. The writer supplies its own `kek`, `kekv` and `cloudIntegrity` fields.
2. Await each `writer.encryptNext(bytes)`. Send one full `writer.partSize` of plaintext at a time, with exactly the remaining bytes for the last part. An empty file has one empty part.
3. Stage the returned ciphertext at its zero-based index. Retry storage with those same bytes. Once a part succeeds the writer has advanced.
4. Check `writer.finish()`, then persist its encrypted metadata and ciphertext lengths with the staged parts. The host must confirm storage and authorization before publishing. Close abandoned writers in a `finally` block.
5. Open the selected revision with `openFile(ref, encryptedMetadata)`. Pass complete ciphertext parts to `reader.decryptPart(index, bytes)` in any order. Slice authenticated plaintext in the host for range reads. Close the reader when finished.

### Records and factors

For the first record, seal the JSON metadata object with the record metadata context in [FORMAT.md](FORMAT.md). Pass it in `RecordRef.encryptedMetadata`. Store the returned metadata and ciphertext together on every successful revision. Compression and application serialization belong to the host.

For known legacy records, `allowUnmarked: true` lets the host read metadata that only identifies the domain. Verify the record identity in the host before saving. The next successful `encryptRecord` binds that metadata to the supplied record context. Persist both returned fields together so the new revision opens with the default read settings.

File writes, version 4 file reads and factored records use `options.factor(request, signal)`. Authorize the request against the active scope and selected object, honor cancellation and return a canonical base64 string encoding 32 bytes. The same authorized request must reproduce the same factor on read. Never substitute a local default when the service is unavailable.

## Build and verify

Use Node 24 for development. The package is ESM. Browser bundles need Web Crypto in a secure context and the AWS browser SDK's `Buffer` shim. For esbuild, inject a module exporting `{ Buffer }` from `buffer` in both page and worker builds. The library does not set globals.

```sh
npm ci --ignore-scripts
npm test
npm pack --dry-run
```

Tests use synthetic keys and local providers. See [examples and assertions](test/data.test.mjs) and [compile-time checks](test/api.ts). The Node harness supplies a browser global for the SDK. The runtime target is a browser or worker.

The [UnoLock read tests](test/unolock.test.mjs) open [fixed samples from earlier writers](test/fixtures/README.md) without re-encrypting them. Keep these samples when changing the library.

Licensed under [AGPL-3.0-only](LICENSE).
