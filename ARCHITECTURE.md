# Data Crypto architecture

A host creates one service for an authorized keyring, storage domain and space. It owns the selection of all three. The service turns application values into stored bytes and opens them again. It has no account lookup, network client, database, transfer queue or user interface.

## Components

```mermaid
flowchart TD
  H["Host crypto component"] -->|Authorized key and scope| D["DataCrypto"]
  H -->|Select or commit a revision| S["Host storage"]
  D -->|Text and binary| C["Codec"]
  D --> M["Metadata"]
  D --> R["Records"]
  D --> F["File handles"]
  F --> M
  R --> M
  M --> C
  F --> C
  R --> C
  C --> K["AWS SDK and bound keyring"]
  F --> B["Storage header handling"]
  R --> B
  B -->|When required| P["Host factor provider"]
  B --> W["Web Crypto"]
```

The arrows show who calls whom. The host passes ciphertext to storage. The library calls only the supplied provider when a format needs a factor. Its return values contain no storage operation or commit instruction.

| Boundary | Responsibility | Source |
| --- | --- | --- |
| Factory | Import a copy of a key or use an authorized non-extractable handle. | [index.ts](src/index.ts) and [keyring.ts](src/keyring.ts) |
| AWS adapter | Bind a host-owned keyring with its existing context ordering. | [aws.ts](src/aws.ts) |
| Service | Capture scope options, expose operations and combine cancellation signals. | [service.ts](src/service.ts) |
| Codec | Invoke the SDK and check the expected encryption context before returning bytes or text. | [codec.ts](src/codec.ts) |
| Metadata | Build the typed identity, copy application fields and preserve storage fields on updates. | [metadata.ts](src/metadata.ts) |
| Records | Produce a revision pair, select its read format and obtain the per-revision factor. | [records.ts](src/records.ts) |
| Files | Validate the reference, track the next write index and authenticate independently readable parts. | [files.ts](src/files.ts) |
| Header | Implement the versioned storage transform and the callback lifetime. | [header.ts](src/header.ts) |
| Results | Convert failures to a bounded public result and discard work after cancellation. | [internal.ts](src/internal.ts) |

The [public types](src/types.ts) use browser primitives. Only the optional `/aws` entry point asks the host for an SDK keyring. A page and a worker each bind their own service in the realm that owns the ring.

## Key ownership

There are two entry paths to the same object. The host selects the path and the ring before starting work. The library never changes rings inside a service.

```mermaid
sequenceDiagram
  participant H as Host
  participant D as Data Crypto
  participant K as SDK keyring
  alt Host supplies key material
    H->>D: createDataCrypto(options, source)
    D->>D: Capture options and check name and key form
    D->>K: Create ring with UTF-8 context ordering
  else Host owns an SDK ring
    H->>D: bindKeyring(options, ring)
    D->>D: Capture options and retain ring configuration
  end
  D->>D: Check ring class and subscribe to the captured lifetime
  D-->>H: Result containing the service
  H->>D: Close or abort the scope
  D->>D: Release ring reference and close handles
```

A byte-array input is copied for import. The caller owns the original bytes. A supplied `CryptoKey` must be non-extractable and usable for both AES-GCM operations. Both paths check the SDK class in the current realm. The [keyring factory](src/keyring.ts) orders context names by UTF-8 bytes. The adapter preserves the supplied [context ordering](COMPATIBILITY.md#context-ordering). The host remains responsible for the material and authorization of that ring. See [key and data boundaries](SECURITY.md#key-and-data-boundaries).

## What crosses the boundary

The host supplies an object identity from its selected route. For a file it also supplies the exact plaintext size. The package constructs the file and record contexts. Callers supplying their own text context must use the same public fields on both sides. Context fields are visible in the AWS message.

The optional factor provider receives a frozen request with the ID, space, storage type, nonce and optional revision pin. It also receives an abort signal. The host authorizes this request and returns a base64 value representing 32 bytes. It owns service credentials, response matching and transport cancellation. No URL, user session or provider exception is part of the package API.

The host persists encrypted bytes and their matching sealed metadata. The metadata helpers let it read or change application fields without handling the storage seed. A host with access to the underlying ring is trusted. These helpers reduce accidental handling of internal fields.

## File lifecycle

### Writing and publishing

```mermaid
sequenceDiagram
  participant H as Host
  participant D as Writer
  participant P as Provider
  participant S as Storage
  H->>D: beginFile with reserved ID and size
  D->>D: Snapshot metadata and prepare file state
  D->>P: File request and cancellation signal
  P-->>D: Authorized factor
  D-->>H: Writer ready
  loop Each complete plaintext part in order
    H->>D: encryptNext(bytes)
    D-->>H: Index and ciphertext
    H->>S: Stage those exact bytes
    S-->>H: Storage receipt
  end
  H->>D: finish()
  D-->>H: Sealed metadata and ordered sizes
  H->>H: Recheck access and revision
  H->>S: Publish the staged revision
```

1. Reserve an ID, storage type and size. The writer snapshots the supplied metadata and prepares its file state. A factored file uses one callback per opened writer or reader.
2. Supply complete plaintext parts in order. Only one write can be in flight. The writer advances after successful encryption. Stage each returned part at its zero-based index.
3. Retry a failed storage request with the returned bytes. If those bytes were lost, abandon the upload and start another writer. The package cannot reconcile remote parts or resume a process after restart.
4. Finish after the exact declared size. A successful finish returns ordered ciphertext lengths and sealed metadata. Once sealing begins the writer closes even if sealing fails. A premature finish returns `invalid-state` and leaves the writer available.
5. Confirm the selected revision and current authorization before publishing the manifest. Discard abandoned staged bytes according to the host's storage rules.

### Reading a range

```mermaid
sequenceDiagram
  participant H as Host
  participant D as Reader
  participant P as Provider
  participant S as Storage
  H->>S: Select revision and retrieve manifest
  S-->>H: Sealed metadata and part sizes
  H->>D: openFile with trusted identity and size
  D->>D: Authenticate metadata and check geometry
  opt File profile requires a factor
    D->>P: Request for this file and revision pin
    P-->>D: Authorized factor
  end
  D-->>H: Reader ready
  H->>S: Fetch complete part at original index
  S-->>H: Ciphertext
  H->>D: decryptPart(index, bytes)
  D->>D: Verify SDK message, context and length
  D-->>H: Authenticated part or failure
  H->>H: On success, recheck access and slice
  H->>D: close()
```

A reader checks the sealed metadata against the selected identity. It can open parts in any order. Provide an entire encrypted part with its original index and slice the verified plaintext afterward. The package keeps the input buffer intact. The host controls ranges, caching, parallelism and any outer container.

## Record lifecycle

```mermaid
sequenceDiagram
  participant H as Host
  participant D as Data Crypto
  participant P as Provider
  participant S as Storage
  alt New record
    H->>D: createRecord with a reserved ID
    D->>D: Snapshot fields and create a seed
  else Existing record
    H->>D: encryptRecord with sealed metadata
    D->>D: Authenticate metadata and select seed
  end
  D->>D: Prepare a fresh nonce and seal text
  D->>P: Request for this record and nonce
  P-->>D: Authorized factor
  D-->>H: AF1 body and matching sealed metadata
  H->>S: Commit pair if revision is still current
  alt Commit accepted
    S-->>H: Committed revision
    H->>H: Update cache for that revision
  else Conflict
    S-->>H: Current revision changed
    H->>H: Discard pending result and resolve conflict
  end
```

Use `createRecord` once for a newly reserved ID. Use `encryptRecord` with the selected sealed metadata for edits. The first operation creates the storage state. Each revision receives a fresh nonce. If metadata is already current, an edit returns the same encrypted metadata. Publish both returned fields as one logical revision. Resolve concurrent writes with a host revision check.

`readMetadata` returns a detached object without the storage fields. `updateMetadata` applies a shallow merge, preserves those fields and returns a new sealed string. An update does not rewrite file bytes or a record body. Protect metadata writes with the same concurrency controls as content writes. Authorize access to metadata separately because reading it does not require a content factor.

## Lifetime and failure

A service ends when its owner calls `close()` or aborts the scope signal. An operation signal ends only that operation and any file handle it created. Closing a file handle leaves the service usable. A provider waiting on a remote service may still finish after cancellation. The package releases the waiting caller and discards late responses. SDK work that has already started can finish internally.

Abort the old scope when replacing a keyring or changing authorization. Recheck access before consuming cached plaintext or publishing a completed asynchronous result. See [failure handling](SECURITY.md#failure-handling) and [the storage format](FORMAT.md) for the exact compatibility contract.

## Cancellation decisions

| Event | Package behavior | Host action |
| --- | --- | --- |
| Keyring lifetime ends | Service closes. Dependent file handles close and pending provider waits settle as `closed`. | Stop new work, cancel outstanding I/O and retire caches for this scope. |
| Reference signal aborts | The operation and its file handle end. Other operations remain available. | Abandon this transfer or edit. Start with a fresh signal if authorized. |
| Reader or writer closes | The handle stops accepting work. The service remains usable. | Dispose of buffers and incomplete staging owned by this transfer. |
| Provider fails while the scope is active | A thrown or rejected provider error becomes `unavailable`. An invalid encoded response becomes `invalid-data`. | Handle access and transport errors in the provider. Keep its exception out of the public result. |
| SDK work finishes after cancellation | The result boundary checks lifetime before returning success. | Discard application results that became stale after delivery. |

A file or record reference with its own signal uses `AbortSignal.any` to join that signal with the service lifetime. The host can abort the reference while the provider is still pending, before a reader or writer exists. The provider must observe the signal independently to stop its own work. See [R08](AUDITOR-GUIDE.md#trace-the-decisions).

## Storage and transfer boundaries

| Interface | Package responsibility | Host responsibility |
| --- | --- | --- |
| [Keyring adapter](src/aws.ts) | Construct UTF-8 ordered rings, invalidate scoped bindings and isolate request factors. | Select the authorized ring. Revoke the scope on logout or replacement. |
| [File codec](src/files.ts) | Use the same mask, context, authorization and part checks for sealed metadata and host-owned fields. | Authenticate the fields before opening a stored file. Persist completed fields in the protected metadata envelope. |
| [Native delivery](src/native.ts) | Authenticate the AWS header, derive a recipient envelope and bind the sealed key to the selected part. | Trust the recipient through a local bridge. Validate job ownership, ranges and response sizes. Authenticate frames and any required signature on the receiver. |
| [Cache authenticator](src/cache.ts) | Derive opaque addresses and per-entry block tags. | Authorize cache access, handle revocation and enforce file completeness and freshness. |
| [Attachments](src/attachments.ts) | Validate counters, derive nonces and apply AES-GCM to message parts. | Supply the authorized key, unique attachment identity and correct read policy. |
| [Signed JSON](src/proofs.ts) | Generate Ed25519 material, serialize, digest, sign and verify. | Select the required protocol profile, trusted signer, purpose, identity, validity window and replay policy. |

Only a host holding an SDK ring can use the extended file adapter. A standard file reader exposes plaintext part reads and close. The extended reader also permits delegation to a native public key. The receiving job needs its own authorization and trusted channel. Delegation authenticates the header before wrapping. It cannot establish integrity of unread content.
