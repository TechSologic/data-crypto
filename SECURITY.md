# Security and review guide

## Trust boundary

The host authenticates the user, authorizes the selected object and revision, chooses the keyring and controls its lifetime. The library handles the storage representation within that scope. An object ID, a space number or a valid encrypted message alone does not establish current access.

Treat the host runtime, its dependencies and the factor provider as trusted. Code running with the same capabilities can call the same operations. Keep the service behind the application’s crypto interface. The package has no network, credential store or recovery mechanism.

## What success establishes

| Successful operation | Evidence inside the service | Host decision that remains |
| --- | --- | --- |
| `createDataCrypto` or `bindKeyring` | A service accepted the supplied key form or SDK ring and scope options. | Establish who may use that key for the chosen domain, space and operation. |
| `decryptString` | The SDK accepted the message. The domain and requested context policy matched. | Supply all required expected fields. For an unmarked message, establish identity separately. |
| `decryptBinary` | The SDK accepted a complete message with the expected object ID and binary type, without a part binding. | Establish space separation and select the correct revision. |
| `readMetadata` | The SDK accepted metadata under the requested identity policy. The result omits the reserved storage fields. | Authorize metadata access and decide which application fields may be disclosed. |
| `openFile` | The selected metadata opened and the library prepared a reader for its declared profile. | Select a trusted revision, byte count and source for the ordered ciphertext lengths. Individual parts still need verification. |
| `decryptPart` | The SDK accepted the part. Its context, applicable position policy and expected plaintext length matched. | Deliver bytes only while the transfer is authorized. Decide whether the complete object is available. |
| `decryptRecord` | The record opened under the selected profile and context policy. AF1 used the provider for the stored nonce. | Establish that the selected revision is current and the metadata goes with it. |
| `finish` or a record write | The package produced a manifest or revision pair. | Check storage receipts, access, revision conflicts and publication. |

## Key and data boundaries

| Material | Origin and use | Lifetime and handling |
| --- | --- | --- |
| Caller key bytes | The factory imports a copy of 32 bytes into the raw AES ring. | The import copy is cleared in a `finally` block. The host manages its original. |
| Key handle or ring | The host supplies a non-extractable AES-GCM handle or a configured SDK ring. | The codec releases its ring reference on close. Other references remain under host control. |
| AWS message keys | The AWS browser SDK handles the message keys and authentication. | The public API exposes ciphertext, plaintext and handles. The SDK manages its own internal copies. |
| Storage seed | A new file or a record needing a seed gets random bytes held in encrypted metadata. | Treat decrypted metadata as sensitive. The application helpers omit reserved fields from results. |
| Provider response | An authorized external service returns 32 bytes encoded as base64. | The package uses the decoded bytes for derivation. Avoid logging, persisting or sharing the response outside its intended scope. |
| File state | An open transfer holds a fixed mask or a Web Crypto handle for an indexed profile. | Closing clears a retained fixed mask, releases the mask reference and aborts the handle. |
| Public context and routing | The application supplies identifiers. The SDK includes encryption context in the message. | Context is visible. Storage can also observe object sizes, timing and routing. Choose identifiers accordingly. |
| Returned data | Successful reads return application strings, objects or byte arrays. | The receiving code owns its buffers, caches and any copies sent to other processes. |

Immutable JavaScript strings, engine copies and SDK internals cannot be reliably erased by calling `close()`. A non-extractable handle can still be used by code with authority to call it. Apply isolation and least privilege in the host.

## Integrity and freshness

The AWS SDK authenticates the message. The versioned header transform is part of the storage representation. The reader restores the required representation before asking the SDK to open the message. See [storage formats](FORMAT.md) for the ordered checks.

File position is an additional property. With `cloudIntegrity` present, each part's expected context includes the generation, file ID, total plaintext size, fixed part size and original zero-based index through a digest. With that field absent, the reader checks the applicable file context and expected length without claiming the same generation and position guarantee. The write option selects new output. The authenticated metadata selects the read policy.

The package does not keep a trusted revision counter. A stored message can be authentic and still be stale. The application selects a revision, checks its authorization at use time, enforces storage preconditions on writes and invalidates superseded cache entries.

## Provider and cancellation

The host authenticates its provider and associates each reply with the object, grant, nonce and selected revision. `pinRevision` is passed through when supplied. The library does not interpret it or consult the storage service. The provider still needs to check the requested scope.

A pending provider wait settles on cancellation even if the provider continues its own work. An in-progress SDK call may finish internally. The caller must stop pending external operations and recheck the grant before handing a result to another component. The [cancellation table](ARCHITECTURE.md#cancellation-decisions) distinguishes service, operation and handle cancellation.

## Review map

| Decision | Source | What to check |
| --- | --- | --- |
| Which key can be used? | [index.ts](src/index.ts), [aws.ts](src/aws.ts), [service.ts](src/service.ts) | Validate key input or bind the selected AWS ring. One service holds one ring. |
| Which object was opened? | [codec.ts](src/codec.ts) | Require SDK authentication, then verify expected context fields before releasing plaintext. |
| Who owns the metadata fields? | [metadata.ts](src/metadata.ts) | Require identity checks and preserve reserved fields across application updates. |
| Which file and position? | [files.ts](src/files.ts) | Pin the reference, validate metadata and lengths, and derive the expected position from the read index or writer state. |
| Which factor and header fields? | [header.ts](src/header.ts) | Check the scope, metadata version and message layout. Only the encrypted data key fields receive the storage transform. |
| Which record revision? | [records.ts](src/records.ts) | Pair the sealed metadata with the revision. A factored envelope always takes the factor path. |
| What happens at close or failure? | [service.ts](src/service.ts), [internal.ts](src/internal.ts), [codec.ts](src/codec.ts) | Discard results after cancellation, release the ring reference and limit exposed errors. |

## Host obligations

- Keep [context ordering](COMPATIBILITY.md#context-ordering) consistent across authorized readers and writers. Test a change of locale with stored ciphertext. A failed read must leave the stored revision intact.
- Derive expected context from trusted routing information. Match all fields relevant to the operation. Never put secrets in the AWS encryption context. Binary objects rely on the ring and object ID for scope. Include the space in typed text contexts where required.
- Request `allowUnmarked` only for data known to permit domain-only text. Those envelopes cannot prove the typed identity. Keep positional binding enabled where supported. Files without that binding lack its authenticated generation and geometry checks.
- Authorize metadata access before calling the metadata helpers. They authenticate the metadata using the bound keyring. They do not request a content factor. Treat application metadata as sensitive and keep host-only fields out of stored objects.
- Use `createRecord` for a newly reserved ID. The library cannot tell whether that ID already exists in storage. For edits, require the corresponding sealed metadata and recheck the selected revision at commit.
- Validate access again before returning cached data or publishing a revision. The package cannot establish freshness, detect rollback of a complete valid revision or confirm durable storage. Keep revision and cache policy in the host.
- An operation signal cancels its file or record work. Aborting the service closes all dependent handles. Already running SDK work may finish. Closing releases callers waiting for a factor and discards late responses. A provider that ignores the signal may continue its own work. Closing cannot erase caller-owned keys, returned plaintext, immutable strings or SDK and engine copies. Release host references and clear owned mutable secrets when practical.
- Never log plaintext, raw keys, decrypted metadata, factors or provider errors. The host should apply its own input size limits before buffering data and dispose of incomplete writes.

## Dependency review

Use the repository lockfile and the application's installed tree as separate evidence. The package uses the AWS browser SDK as a peer. The SDK and host keyring must resolve compatibly in each realm. Check the SDK version, raw keyring dependency, base64 conversion and browser buffer shim in the actual build. The application supplies its own bundling and runtime policy.

Record the dependency tree and lockfile digest alongside test results. A source test does not establish what the consuming application bundled. See [contributor checks](CONTRIBUTING.md#dependency-changes) and [review evidence](AUDITOR-GUIDE.md#reproduce-the-package).

## Failure handling

| Reason | Response |
| --- | --- |
| `closed` | Discard work for the cancelled operation or handle. If the scope closed, reauthorize before opening another. |
| `invalid-state` | Check part order, completion and concurrent writes. |
| `invalid-data` | Reject the operation. This includes malformed inputs and SDK failures. |
| `context-mismatch` | Stop and verify routing and identity. Never relax the context to retry. |
| `unavailable` | Check the factor provider and, when using per-operation cancellation, availability of `AbortSignal.any`. |

## Reporting

Record the affected version and artifact digest, runtime, operation, expected and observed results, compatibility settings and impact. Identify the component responsible for a fix. Keep raw application logs and sensitive details out of public issues. Use the maintainers' designated private reporting channel. If the project has no published private route, request one without disclosing sensitive details.

Use synthetic fixtures for reports and tests. Functional tests do not establish an independent security review.

Use the [auditor guide](AUDITOR-GUIDE.md) and a fresh [worksheet](REVIEW-WORKSHEET.md) to retain evidence for the reviewed artifact.

## Integration requirements

The AWS adapter accepts authenticated storage fields directly. Treat them as confidential, validate the selected identity independently, and supply a known size whenever available. Without a size, the service cannot validate the exact final length. An integrity marker still requires matching geometry. An invalid marker, failed factor or authentication failure must end the operation.

Only deliver a sealed file key to a locally authorized recipient. The envelope binds the job, index, geometry, URL digest, sealed header digest, message ID and signer. The receiver must authenticate all frames, check lengths and finish signature verification before publishing content. Route selection and delivery authorization stay with the host.

A cache address or block tag does not establish freshness. Release an encoded per-entry MAC key only to the selected native reader. Guard exported attachment keys and signing material with the same care as the source keys. Keep counter-only reads as the default. The compatibility reader may retry a version 2 packet with its base IV. This option cannot guarantee the same positional binding as counter-only reads.
