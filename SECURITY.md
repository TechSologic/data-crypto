# Security and review guide

## Trust boundary

The host authenticates the user, authorizes the selected object and revision, chooses the keyring and controls its lifetime. The library handles the storage representation within that scope. An object ID, a space number or a valid encrypted message alone does not establish current access.

Treat the host runtime, its dependencies and the factor provider as trusted. Code running with the same capabilities can call the same operations. Keep the service behind the application’s crypto interface. The package has no network, credential store or recovery mechanism.

## Review map

| Decision | Source | What to check |
| --- | --- | --- |
| Which key can be used? | [index.ts](src/index.ts), [aws.ts](src/aws.ts) | Validate key input or bind the selected AWS ring. One service holds one ring. |
| Which object was opened? | [codec.ts](src/codec.ts) | Require SDK authentication, then verify expected context fields before releasing plaintext. |
| Who owns the metadata fields? | [metadata.ts](src/metadata.ts) | Require identity checks and preserve reserved fields across application updates. |
| Which file and position? | [files.ts](src/files.ts) | Pin the reference, validate metadata and lengths, and derive the expected position from the read index or writer state. |
| Which factor and header fields? | [header.ts](src/header.ts) | Check the scope, metadata version and message layout. Only the encrypted data key fields receive the storage transform. |
| Which record revision? | [records.ts](src/records.ts) | Pair the sealed metadata with the revision. A factored envelope always takes the factor path. |
| What happens at close or failure? | [internal.ts](src/internal.ts), [codec.ts](src/codec.ts) | Discard results after cancellation, release the ring reference and limit exposed errors. |

## Host obligations

- Derive expected context from trusted routing information. Match all fields relevant to the operation. Never put secrets in the AWS encryption context. Binary objects rely on the ring and object ID for scope. Include the space in typed text contexts where required.
- Request `allowUnmarked` only for data known to permit domain-only text. Those envelopes cannot prove the typed identity. Keep positional binding enabled where supported. Files without that binding lack its authenticated generation and geometry checks.
- Authorize metadata access before calling the metadata helpers. They authenticate the metadata using the bound keyring. They do not request a content factor. Treat application metadata as sensitive and keep host-only fields out of stored objects.
- Use `createRecord` for a newly reserved ID. The library cannot tell whether that ID already exists in storage. For edits, require the corresponding sealed metadata and recheck the selected revision at commit.
- Validate access again before returning cached data or publishing a revision. The package cannot establish freshness, detect rollback of a complete valid revision or confirm durable storage. Keep revision and cache policy in the host.
- An operation signal cancels its file or record work. Aborting the service closes all dependent handles. Already running SDK work may finish. Closing releases callers waiting for a factor and discards late responses. A provider that ignores the signal may continue its own work. Closing cannot erase caller-owned keys, returned plaintext, immutable strings or SDK and engine copies. Release host references and clear owned mutable secrets when practical.
- Never log plaintext, raw keys, decrypted metadata, factors or provider errors. The host should apply its own input size limits before buffering data and dispose of incomplete writes.

## Failure handling

| Reason | Response |
| --- | --- |
| `closed` | Discard work for this lifetime. Reauthorize before opening a new scope. |
| `invalid-state` | Check part order, completion and concurrent writes. |
| `invalid-data` | Reject the operation. This includes malformed inputs and SDK failures. |
| `context-mismatch` | Stop and verify routing and identity. Never relax the context to retry. |
| `unavailable` | Check the factor provider and, when using per-operation cancellation, availability of `AbortSignal.any`. |

Use synthetic fixtures for reports and tests. Include the package version, environment, operation, expected result and observed reason. Send sensitive details privately to the maintainers. Functional tests do not establish an independent security review.
