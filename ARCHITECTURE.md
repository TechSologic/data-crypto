# Data Crypto architecture

A host creates one service for an authorized keyring, storage domain and space. It owns the selection of all three. The service turns application values into stored bytes and opens them again. It has no account lookup, network client, database, transfer queue or user interface.

## Components

```text
Host crypto component                    Host storage and transfer code
     | chooses scope and key                ^       |
     v                                      |       | selected ciphertext
createDataCrypto or bindKeyring              |       |
     |                                      |       |
     v                                      |       v
DataCrypto  <-------->  file handles, revision pairs and sealed metadata
     |
     +-- codec -------------------> AWS Encryption SDK and one raw AES keyring
     +-- metadata ----------------> object identity and application fields
     +-- records -----------------> record body and metadata pair
     +-- files -------------------> file geometry and part order
            records and files
                    |
                    +-- header ---> factor callback and Web Crypto
```

| Boundary | Responsibility | Source |
| --- | --- | --- |
| Factory | Import a copy of a key or use an authorized non-extractable handle. | [index.ts](src/index.ts) |
| AWS adapter | Bind a host-owned keyring, expose the public service and combine cancellation signals. | [aws.ts](src/aws.ts) |
| Codec | Invoke the SDK and check the expected encryption context before returning bytes or text. | [codec.ts](src/codec.ts) |
| Metadata | Build the typed identity, copy application fields and preserve storage fields on updates. | [metadata.ts](src/metadata.ts) |
| Records | Produce a revision pair, select its read format and obtain the per-revision factor. | [records.ts](src/records.ts) |
| Files | Validate the reference, track the next write index and authenticate independently readable parts. | [files.ts](src/files.ts) |
| Header | Implement the versioned storage transform and the callback lifetime. | [header.ts](src/header.ts) |
| Results | Convert failures to a bounded public result and discard work after cancellation. | [internal.ts](src/internal.ts) |

The [public types](src/types.ts) use browser primitives. Only the optional `/aws` entry point asks the host for an SDK keyring. A page and a worker each bind their own service in the realm that owns the ring.

## What crosses the boundary

The host supplies an object identity from its selected route. For a file it also supplies the exact plaintext size. The package constructs the file and record contexts. Callers supplying their own text context must use the same public fields on both sides. Context fields are visible in the AWS message.

The optional factor provider receives a frozen request with the ID, space, storage type, nonce and optional revision pin. It also receives an abort signal. The host authorizes this request and returns a base64 value representing 32 bytes. It owns service credentials, response matching and transport cancellation. No URL, user session or provider exception is part of the package API.

The host persists encrypted bytes and their matching sealed metadata. The metadata helpers let it read or change application fields without handling the storage seed. A host with access to the underlying ring is trusted. These helpers reduce accidental handling of internal fields.

## File lifecycle

1. Reserve an ID, storage type and size. The writer snapshots the supplied metadata and prepares its file state. A factored file uses one callback per opened writer or reader.
2. Supply complete plaintext parts in order. Only one write can be in flight. The writer advances after successful encryption. Stage each returned part at its zero-based index.
3. Retry a failed storage request with the returned bytes. If those bytes were lost, abandon the upload and start another writer. The package cannot reconcile remote parts or resume a process after restart.
4. Finish after the exact declared size. A successful finish returns ordered ciphertext lengths and sealed metadata. Once sealing begins the writer closes even if sealing fails. A premature finish returns `invalid-state` and leaves the writer available.
5. Confirm the selected revision and current authorization before publishing the manifest. Discard abandoned staged bytes according to the host's storage rules.

A reader checks the sealed metadata against the selected identity. It can open parts in any order. Provide an entire encrypted part with its original index and slice the verified plaintext afterward. The package keeps the input buffer intact. The host controls ranges, caching, parallelism and any outer container.

## Record lifecycle

Use `createRecord` once for a newly reserved ID. Use `encryptRecord` with the selected sealed metadata for edits. The first operation creates the storage state. Each revision receives a fresh nonce. If metadata is already current, an edit returns the same encrypted metadata. Publish both returned fields as one logical revision. Resolve concurrent writes with a host revision check.

`readMetadata` returns a detached object without the storage fields. `updateMetadata` applies a shallow merge, preserves those fields and returns a new sealed string. An update does not rewrite file bytes or a record body. Protect metadata writes with the same concurrency controls as content writes. Authorize access to metadata separately because reading it does not require a content factor.

## Lifetime and failure

A service ends when its owner calls `close()` or aborts the scope signal. An operation signal ends only that operation and any file handle it created. Closing a file handle leaves the service usable. A provider waiting on a remote service may still finish after cancellation. The package releases the waiting caller and discards late responses. SDK work that has already started can finish internally.

Abort the old scope when replacing a keyring or changing authorization. Recheck access before consuming cached plaintext or publishing a completed asynchronous result. See [failure handling](SECURITY.md#failure-handling) and [the storage format](FORMAT.md) for the exact compatibility contract.
