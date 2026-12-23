# Compatibility and rollout

Package semver identifies a software build. The envelope, authenticated metadata, object identity and host settings determine how to read a stored value. Keep a record of these choices for each data population. A successful read leaves the stored bytes alone.

## Settings that affect readers

| Setting | Default | Effect | Decision to record |
| --- | --- | --- | --- |
| `domain` and key name | Required by the factory | Select stable context and keyring identity. Domain also enters file and record processing. | Preserve exact spelling and case. Record the ring namespace when binding an existing ring. |
| `spaceId` | Required | Supplies the factor scope and the decimal space ID in metadata and record contexts. | Select the authorized ring independently. Bind the space explicitly for custom text where applicable. |
| `consumeTextBOM` | `false` | Text and record reads preserve a leading U+FEFF. With `true`, they consume one. | Match the consuming application's reader, including before JSON parsing or decompression. |
| `allowUnmarked` | `false` per call | Allows a missing marker on an explicitly typed read. Expected fields present in an unmarked message must match. A present marker requires the expected version and all fields. | Enable only for a known population whose identity the host verifies separately. |
| `bindFileParts` | Enabled unless `false` | Adds positional metadata to new files. The reader follows the sealed metadata. | Qualify every supported reader before changing writer policy. |
| `pinRevision` | Absent | Optional opaque string forwarded with a factor request. | Document how the provider interprets it and which revision the host commits. |

Binary operations and file parts never strip an encoding marker. Metadata parsing accepts an optional initial byte order mark in its JSON text independently of the text setting. A literal leading U+FEFF and a byte order mark have the same encoding. A reader that consumes it cannot infer the original intention.

The browser SDK strips a leading U+FEFF when decoding each header field. Writes reject it in IDs, context names and values, domains, key names and namespaces. Read the original spelling in a runtime that preserves it if earlier data contains such a field. Never trim an identifier to make a read succeed. The body setting `consumeTextBOM` has no effect on headers.

## Context ordering

The raw AES keyring sorts context names when it wraps and unwraps a data key. Both operations must produce the same order. The encrypted message does not identify the writer's locale. Even ASCII names such as `chapter` and `date` can sort differently in English and Czech.

| Entry point | Ordering | Integration check |
| --- | --- | --- |
| `createDataCrypto` | Sets `utf8Sorting: true` for reads and writes. | Verify that supported readers can open the resulting messages. |
| `bindKeyring` | Keeps the supplied ring's configuration. | Set `utf8Sorting: true` when constructing a ring for new data. Check each page and worker independently. |

For data written with locale-dependent sorting, test representative stored messages using the original context names. If the orders differ, keep a compatible reader available with the original ring configuration and matching collation. Select that reader from trusted host information before opening a scope. The service never retries with another ring. Changing a runtime locale or a keyring setting does not rewrite stored data.

Run the following from a built source checkout. Each process reports its effective locale and runs both fixed reads and keyring tests.

```sh
for locale in en_US de_DE cs_CZ uz_UZ haw_US; do
  LC_ALL="$locale.UTF-8" node -p 'Intl.Collator().resolvedOptions().locale'
  LC_ALL="$locale.UTF-8" node --test test/scope.test.mjs test/unolock.test.mjs || exit 1
done
```

These checks cover the included samples. Qualify application-specific context names by exchanging the same ciphertext across the actual writer and reader builds. Include a change of locale between storage and retrieval.

## File profiles

The file reference carries the original plaintext size, type and object ID. All rows use complete parts at their original zero-based index. Metadata is authenticated before selecting the read path.

| Stored profile | Reader requirement | Current writer |
| --- | --- | --- |
| No `kek`, `kekv` or `cloudIntegrity` | Standard AWS message with the expected file context | Read only |
| `kek` and absent version, 1 or 2 | Fixed-mask representation | Read only |
| Version 3 | Indexed representation with a 48-byte seed | Read only |
| Version 4 | Indexed representation with a 48-byte seed and a provider response for this file | New files |

The positional setting is a separate dimension. When present, the reader validates its version, generation, size and chunk size. The reader checks the matching presence or absence of the part binding. Changing a writer flag cannot convert an existing file. A metadata rename preserves its storage profile.

For outer containers, keep version bytes, framing, compression and offsets in the host. Translate transport part numbers once at the boundary. The package accepts a complete ciphertext part, regardless of how the storage provider numbers requests.

## Text and record profiles

| Input | Read behavior | On an explicit write |
| --- | --- | --- |
| Domain-only text | Omit the requested context. An explicitly typed read requires an approved unmarked policy. | A supplied context creates a typed message. |
| Typed text | Supply the required fields. A domain-only read rejects a marked message. | Keep the application's identity fields stable. |
| Unprefixed record without a seed | Open the ordinary text message under the applicable record context policy. | A first factored write creates the required seed. |
| Unprefixed record with a seed | Metadata version 2 selects the fixed-mask candidate first. Other supported record metadata selects the ordinary candidate first. | A successful edit writes AF1 with matching sealed metadata. |
| AF1 record | Require a valid nonce, seed and provider response. The recognized prefix selects the factored path. | Each edit receives a fresh nonce. Current typed metadata may be reused unchanged. |

A context mismatch ends the read. An unmarked exception never authorizes a conflicting present identity field. Record metadata supports absent version, 1 or 2. File mask versions 3 and 4 belong to files. See the [format reference](FORMAT.md) for the byte layout.

## What changes stored data

- `decryptString`, `decryptBinary`, `readMetadata`, `openFile`, `decryptPart` and `decryptRecord` leave storage unchanged.
- `updateMetadata` returns newly sealed typed metadata with a shallow merge. It preserves internal storage fields. Only the host can commit the replacement.
- `encryptRecord` can return a new metadata string when adding a seed, updating the metadata version or binding previously unmarked metadata. Commit the returned pair together. Retain the prior pair until the host accepts the new revision.
- A new file writer generates fresh file state. Its output belongs to a single staged upload. Use the original ciphertext for storage retries.

## Qualify a reader or writer

1. Inventory supported readers, key names, domain strings, context fields, file versions, revision policy and encoding settings. Include page, worker and native consumers.
2. Run the fixed read samples from a clean source checkout. Record the stored sample digest and the observed read outcome. Preserve sample bytes and expected outputs.
3. In a disposable environment, read fixtures from each supported writer with the candidate. Then use each supported reader to open candidate writes, including empty files, multipart files and record edits.
4. Confirm that metadata-only edits preserve content readability and storage fields. Check both positional settings wherever the application supports them.
5. Exercise a cancelled upload, rejected provider request, changed revision and closed scope. Confirm storage and cached results reflect only committed, authorized revisions.
6. Enable writes only for reader combinations with evidence. Keep the previous reader available for existing data until the application has proved its replacement.

## Rollback

Before enabling a new writer, verify that the intended rollback build can read its output. If a deployment needs to stop writes, retain existing committed bytes and the matching metadata. Resume only with a reader that supports all committed profiles. Switching a flag or restoring an old package cannot undo a committed representation change. Any conversion belongs in an explicit, separately reviewed host operation.

## Fixture evidence

The source checkout contains `test/fixtures/README.md`, `test/fixtures/unolock.json` and `test/unolock.test.mjs`. The provenance file records the producing implementations and the synthetic inputs. Some multipart samples contain only the final part. Their result establishes a read at that index. Use the full multipart tests for complete-file behavior. See [review steps](AUDITOR-GUIDE.md#run-a-focused-check).
