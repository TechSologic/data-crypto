# Developer guide

Bind Data Crypto inside the component that already owns key selection. Most application code only needs a small operation such as saving a record or opening one file part. Give the storage layer ciphertext, sealed metadata and the information needed to commit a revision.

See [installation](README.md#install), [the service contract](src/types.ts) and [compiled examples](test/examples.ts). The examples below use TypeScript modules. Each block stands on its own.

## Configure the browser build

Run in a secure context with Web Crypto. Resolve one copy of `@aws-crypto/client-browser@5.0.2` within each JavaScript realm. A page and its worker can each own a ring. Passing a ring from another realm or a different SDK instance can fail the class check.

For esbuild, add `buffer@6.0.3` to the application and create a shim module containing `export { Buffer } from 'buffer'`. Set `inject: ['./shim.js']` and `define: { global: 'globalThis' }` for both builds. The package does not modify globals. Test the bundled page and worker together.

## Choose a scope

A scope combines one authorized ring with a domain, a space and a lifetime. Keep the domain spelling, key name and space mapping stable across readers. In a multi-tenant application the host must select the right keyring and context for the tenant. Changing `spaceId` alone does not partition all operations.

| Host has | Entry point | Ownership |
| --- | --- | --- |
| 32 authorized bytes | `createDataCrypto` | The library copies the bytes for import. The host owns the source buffer and its disposal. |
| A non-extractable AES-256-GCM `CryptoKey` | `createDataCrypto` | The key must support encrypt and decrypt. The host owns its references. |
| An AWS raw AES browser keyring | `bindKeyring` from `@techsologic/data-crypto/aws` | Bind the instance from the same installed SDK and realm. The host owns its configuration. |

The factory sets `utf8Sorting: true`. If the host constructs a ring for new data, set this option on the ring in **each** writer and reader. `bindKeyring` uses the ring as supplied. Check [context ordering](COMPATIBILITY.md#context-ordering) before switching any reader of stored data.

Both entry points capture the supplied options before asynchronous work begins. A class can supply getters and a provider method. The method keeps its original receiver. Replacing the signal property later leaves the original lifetime in effect. A provider method can still read mutable state on its receiver. Check that its grant remains current before returning a factor.

Use a separate service inside a worker. Carry a host-approved reference across the process boundary according to platform policy. Keep authorization decisions and keys out of ordinary transfer messages. Dispose of the old scope before selecting a replacement.

## Factor provider

The provider is the application's adapter to its authorization service. Configure it when binding the scope. The library passes a frozen `FactorRequest` plus the signal for that work. The host owns the request protocol, authentication, response validation and transport cleanup.

| Request field | Origin and interpretation |
| --- | --- |
| `id` | Object ID supplied by the host |
| `spaceId` | Non-negative safe integer from the bound scope |
| `type` | `Cloud`, `Local` or `Records` |
| `nonce` | Canonical base64 for 32 bytes. The file and record rules differ. See [formats](FORMAT.md). |
| `pinRevision` | Optional opaque string supplied by the host. The provider decides how to check it. |

Return a promise for the canonical base64 encoding of exactly 32 authorized bytes. The same stored object must remain readable under the provider's authorized read policy. A provider that chooses a different value for each call will make a later read fail. Use the selected scope, request and revision to identify the correct response.

This example accepts the host's existing authorization function. It checks that the grant is still current on both sides of an asynchronous lookup. The host also checks the returned response against the selected request inside `lookup`.

```ts
import { createDataCrypto, type FactorRequest } from '@techsologic/data-crypto';

export async function openCollection(
  key: CryptoKey,
  lifetime: AbortSignal,
  current: () => boolean,
  lookup: (request: FactorRequest, signal: AbortSignal) => Promise<string>,
) {
  return createDataCrypto({
    domain: 'Example',
    spaceId: 4,
    signal: lifetime,
    async factor(request, signal) {
      if (!current() || signal.aborted) throw new Error('Inactive grant');
      const response = await lookup(request, signal);
      if (!current() || signal.aborted) throw new Error('Inactive grant');
      return response;
    },
  }, { name: 'collection:4', key });
}
```

Abort the service on revocation. The callback's checks cover only a factor lookup. They have no effect on operations that do not use the provider, such as metadata reads. A denied request must end the operation. Do not supply a local fallback or retry by relaxing the selected identity.

## Text and binary objects

Use the same trusted context on write and read. Give each kind of text a stable type and identifier. A read checks all expected fields. Additional SDK fields are allowed. A context-free read accepts domain-only text. Choose that representation only when domain-level identity is sufficient.

```ts
import type { DataCrypto } from '@techsologic/data-crypto';

export async function roundTripTitle(data: DataCrypto, id: string, value: string) {
  const context = { type: 'title', objectID: id, spaceID: '4' };
  const sealed = await data.encryptString(value, context);
  if (!sealed.ok) return sealed;
  return data.decryptString(sealed.value, context);
}
```

Use `encryptBinary(id, bytes)` and `decryptBinary(id, bytes)` for complete binary objects. The application context carries an object ID and a type. The host supplies any required scope separation through its keyring and ID policy. Binary methods have no file index, file factor or generation. Use a file reader for a part, even for a one-part file.

## Stage a file

Reserve a stable ID and byte count. Pick the type from the storage policy. The host decides how to split the input and how it stages, retries and publishes storage requests. A successful `encryptNext` advances the writer exactly once. Retry a failed upload using that same ciphertext. If it is lost, discard the unfinished staging area and start a new writer.

```ts
import type { DataCrypto, FileRef, Manifest, Result } from '@techsologic/data-crypto';

export async function stageUpload(
  data: DataCrypto,
  id: string,
  input: Blob,
  signal: AbortSignal,
  stage: (index: number, bytes: Uint8Array, signal: AbortSignal) => Promise<void>,
): Promise<Result<Manifest>> {
  const ref: FileRef = { id, type: 'Cloud', size: input.size, signal };
  const opened = await data.beginFile(ref, { mediaType: input.type });
  if (!opened.ok) return opened;
  const writer = opened.value;
  try {
    let offset = 0;
    do {
      const block = input.slice(offset, offset + writer.partSize);
      const bytes = new Uint8Array(await block.arrayBuffer());
      const part = await writer.encryptNext(bytes);
      if (!part.ok) return part;
      await stage(part.value.index, part.value.ciphertext, signal);
      offset += bytes.length;
    } while (offset < input.size);
    return await writer.finish();
  } finally {
    writer.close();
  }
}
```

The loop supplies one empty part for an empty input. Give `stage` a signal that also observes the host session lifetime if the session can end during a storage request. The example uses `return await` so that `finish` settles before the `finally` block closes the handle. Browser I/O and `stage` can throw their own errors. The package's result type covers package calls. Surround the whole transfer with host cleanup for rejected I/O, unsuccessful results and abandoned uploads.

After staging, check receipts, current access and the expected storage revision. Publish the sealed metadata and ordered sizes with the parts. Treat `partSizes` as host-managed routing information. Its entries describe ciphertext bytes. The array is returned separately from the sealed metadata.

## Read a range

1. Select one committed revision. Authorize access before fetching or serving cached data.
2. Build a `FileRef` using the trusted object ID, storage type, total plaintext size, optional revision pin and transfer signal.
3. Call `openFile` once for that revision. Select full ciphertext parts using the host's recorded lengths and any outer-container offsets.
4. Pass each original zero-based index to `decryptPart`. Check the result and authorization before slicing or delivering its plaintext.
5. Close the reader in `finally`. A reader can process parts out of order. Keep memory bounded by limiting the number of concurrent parts.

For example, a range spanning bytes 10,485,758 through 10,485,761 inclusive crosses the 10 MiB boundary. Read complete parts 0 and 1. After both succeed, take the last two bytes of part 0 and the first two bytes of part 1. The storage transport may number its parts differently.

## Edit a record

Reserve a new ID before calling `createRecord`. For an edit, select the previous revision and supply its sealed metadata. Serialize and compress the text in the host if the application format requires it. Use the [record example](README.md#records-and-factors) for a first write and edit.

The following function returns the candidate revision to the host. The application must commit it only while the selected revision and authorization are current.

```ts
import type { DataCrypto, RecordRevision } from '@techsologic/data-crypto';

export async function editRecord(
  data: DataCrypto,
  id: string,
  previous: RecordRevision,
  pinRevision: string,
  signal: AbortSignal,
  edit: (text: string) => string,
) {
  const ref = { id, encryptedMetadata: previous.encryptedMetadata, pinRevision, signal };
  const current = await data.decryptRecord(ref, previous.ciphertext);
  if (!current.ok) return current;
  return data.encryptRecord(ref, edit(current.value));
}
```

Keep the returned body and metadata together, even when the metadata string compares equal to the previous one. A conflict requires a fresh selection and an application-level merge. A completed encryption gives no information about whether a competing write succeeded.

## Change metadata

Authorize the operation before calling either helper. Supply `{ id, type }` and the selected sealed string. `readMetadata` returns a detached object with application fields. `updateMetadata` performs a shallow merge and returns a new sealed string. A patch containing `{ display: { name: 'New' } }` replaces the whole `display` value. To retain sibling fields, merge them in the host first.

The library reserves `kek`, `kekv` and `cloudIntegrity`. Keep application fields JSON-compatible. Snapshotting uses JSON serialization, so use strings for large numeric identifiers and explicit values for absent fields. Preserve the matching content and commit the new metadata with a revision check.

## Cancellation and failure

| Caller intent | Action | Result |
| --- | --- | --- |
| Cancel one pending transfer or record request | Abort the signal on its reference | That operation returns `closed`. Sibling work remains available. |
| Release an open file | Call `reader.close()` or `writer.close()` | Further work on that handle returns `closed`. |
| End the authorized scope | Abort `DataOptions.signal` or call `data.close()` | Bound operations and dependent handles close. Discard pending host work. |
| Stop external I/O | Cancel the host request with its own signal | Transport behavior belongs to the host. |

Per-operation cancellation uses `AbortSignal.any`. Check support in every target realm. An unsupported optional signal returns `unavailable`. A host with a service-wide lifetime still has to propagate cancellation to its own storage operations.

Use the [failure table](SECURITY.md#failure-handling) to decide what to discard. Do not infer that a particular password, key or server was at fault from a generic failure. See [compatibility](COMPATIBILITY.md) before enabling special read settings and [contributor checks](CONTRIBUTING.md) before changing the package.

## Keyring adapters

Use `createKeyring({ name, key })` from `@techsologic/data-crypto/aws` to import a borrowed 32-byte key or a non-extractable AES-256-GCM handle. The caller clears its own bytes. `KeyringScopes` groups bindings by selected space.

Use `install(spaceId, source)` for a dedicated space key. The caller owns the source bytes and clears them after the call. Only the latest pending import can commit. An unsuccessful import leaves the current key active. Calling `remove(spaceId)` or `clear()` also cancels pending installations.

Use `forSpace(spaceId)` when a dedicated key is mandatory. It returns `unavailable` if there is no installed key, including when a default binding was cached. When policy allows a default, pass it as the second argument. The installed key takes priority. Pass a request-specific factor as the third argument and close that service in `finally`.

For a ring managed by the caller, `bind(spaceId, ring, factor)` gives request-specific factors their own service. A borrowed ring cannot displace an installed key. Close that service when the request ends. A call without a factor uses the cached binding. Remove it with `remove(spaceId)` or close the set with `clear()`.

Use `beginStoredFile(ref)` only if the host owns an authenticated metadata envelope. Call `encryptNext` in order, stage the returned parts, check the declared part count, then save `fields` inside that envelope. Close the writer on success or error. The fields contain sensitive storage material. Use `openStoredFile(ref, fields)` with the fields from the same authenticated revision. Omit absent properties. Supplying an empty object explicitly selects a file without a mask. Supply the plaintext size whenever available. Omitting it is restricted to unbound storage without known geometry. The host then owns the length and completion checks.

The extended reader's `sealPart(index, header, delivery)` accepts an authorized P-256 recipient, job identifier, plaintext length, encrypted size and selected URL and range. `hasFileHeader` checks only whether the SDK can parse a header. `importFileRecipient` accepts an uncompressed public point. `fileRevision` pins a job to its file identity, part sizes and revision.

`rewriteLegacyHeader` mutates a fixed-mask message in place. `rewriteLegacyString` returns the rewritten base64 data and mask together. A format adapter with an existing mask must supply it. Omitting the mask creates a fresh one. Always authenticate reconstructed ciphertext before consuming its content.

## Attachments and proofs

`@techsologic/data-crypto/attachments` accepts single-purpose attachment keys. Write version 2 with a fresh key and IV base for each attachment. Retry by resending the saved bytes. Readers default to counter mode. Only a deployment that must read single-IV ciphertext should select `allow-single-iv`. Keep key transfer in the authenticated session.

`@techsologic/data-crypto/proofs` provides `requestProof` for lexically ordered JSON requests and `pointerProof` for recursively sorted JSON records. Each exposes `serialize`, `digest`, `sign` and `verify`. Choose the profile from the protocol before reading a packet. Keep PKCS8 signing material private. `contentDigest` encodes SHA-256 in hex, base64 or base64url. Use `proofNonce` for a fresh 128-bit request nonce.

## Transfer checksums

`@techsologic/data-crypto/checksums` isolates storage transport checksums. Feed each ciphertext part once to `createContentHash().update(bytes)` in upload order and call `digest()` once for a hex SHA-256 value. Call `destroy()` when discarding an incomplete upload. For a complete manifest, `manifestDigest(bytes)` returns the same encoding. Use `contentMD5(bytes)` solely for storage providers that require Content-MD5. Successful checksum verification does not establish authenticity.
