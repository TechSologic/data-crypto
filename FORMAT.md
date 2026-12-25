# Storage formats

The format version lives in the data. Package versions are independent. Reads leave stored bytes unchanged. For rollout decisions use the [compatibility matrix](COMPATIBILITY.md). For the exact code and its test evidence use the [auditor guide](AUDITOR-GUIDE.md#trace-the-decisions).

## AWS messages

The AWS Encryption SDK browser client uses `REQUIRE_ENCRYPT_REQUIRE_DECRYPT` and a raw AES keyring. The factory uses namespace `aes-namespace`, the supplied name, `AES256_GCM_IV12_TAG16_NO_PADDING` and `utf8Sorting: true`. A host-supplied ring retains its [context ordering](COMPATIBILITY.md#context-ordering). The AWS client handles message encryption, key wrapping, authentication and decryption.

Text is UTF-8 inside a base64-encoded AWS message. Binary output is the AWS message as bytes. Context values are strings. The SDK adds its own fields. Readers require the expected application fields to match.

| Payload | Required application context |
| --- | --- |
| Domain-only text | `safeID = domain`, no object version |
| Typed text | `safeID = domain`, `unolockObjectVersion = "1"`, supplied fields |
| Sealed metadata | Typed text with `type = archiveMetadata`, `archiveID`, decimal `spaceID` and `archiveType` |
| Record body | Same identity with `archiveType = Records` and `type = recordsData` |
| Binary object | `type = archiveData` and `archiveID`, no `chunkBinding` |
| File part | Binary identity and the `chunkBinding` specified by the metadata, if present |

`safeID` and `unolockObjectVersion` are reserved wire fields. A typed read accepts a missing marker only with `allowUnmarked: true`. That option preserves the domain check and requires every expected field present in the message to match. It never ignores a present marker. A domain-only read rejects a marked message.

### Text and metadata rules

Text reads preserve an initial U+FEFF. With `consumeTextBOM: true`, one leading U+FEFF is consumed on text and record reads. The option changes no stored bytes. Metadata parsing accepts one optional byte order mark before the JSON object. Binary operations never interpret text encodings. Writers reject unpaired surrogates in message text, identifiers and context fields.

Metadata is a JSON object sealed under the object identity. The top-level fields `kek`, `kekv` and `cloudIntegrity` belong to the storage format. Application metadata cannot supply or replace them. A metadata update authenticates the old object, merges application fields at the top level and seals the result with a typed identity. Reading unmarked metadata without changing it leaves it unmarked. Decimal identifiers larger than the safe JavaScript integer range belong in JSON strings.

## Immutable files

`Cloud` and `Local` share the same encrypted part format. The host supplies the plaintext size, object ID and storage type. Each part is a separate AWS message. Indices start at zero. The part size is 10,485,760 bytes. The last part contains the remaining bytes. A zero-byte file has one part. The manifest contains encrypted JSON metadata and the ordered ciphertext lengths.

New writes use `kekv = 4` with a fresh 48-byte random seed in the base64 `kek` field of the encrypted metadata. The seed stays with the file. A factor request uses the base64 SHA-256 digest of the seed as its nonce. The provider returns a base64-encoded 32-byte factor.

| Metadata | Read profile |
| --- | --- |
| No seed, version or positional binding | Standard AWS message |
| `kek` with absent version, 1 or 2 | Fixed header mask |
| `kekv = 3` | Indexed mask using the seed |
| `kekv = 4` | Indexed mask using a key derived from the factor and seed |

The storage transform applies only to the encrypted data key fields of AWS message format 2. Indexed masks require one 48-byte wrapped key. Version 4 derives the file key using HMAC-SHA-384 keyed by the factor over the UTF-8 label `<domain>:file-seed:v4` followed by the seed. Both indexed profiles use HMAC-SHA-384 keyed by the file key over `<domain>:file-mask:v3`, the four-byte big-endian part index and the 32-byte AWS message ID. The transform XORs the mask with the wrapped key bytes. The SDK authenticates the reconstructed message. The transform alone provides no authentication.

### Position and generation

Writes enable `cloudIntegrity` by default. Its version is 1. It holds a fresh base64 32-byte generation, plaintext `size` and `chunkSize`. The `chunkBinding` context value is the base64 SHA-256 digest of the UTF-8 encoding of this JavaScript expression.

```js
JSON.stringify([domain.toLowerCase() + '-cloud-part-v1', id, generation, size, chunkSize, index])
```

`bindFileParts: false` omits the positional binding on writes. Readers follow the authenticated metadata regardless of the write setting. They require the expected part length and matching presence or absence of `chunkBinding`.

## Streamed attachment parts

`encryptAttachmentPart` accepts a caller-supplied AES-GCM key and `{ v: 2, iv }`. The `iv` string is standard Base64 for 12 bytes. The caller converts any transport-specific encoding. The library copies the first eight bytes and writes the unsigned 32-bit part index in big-endian order into the final four bytes. Index zero is the first part. The function rejects non-integers and values outside 0 through 4294967295.

The output contains ciphertext followed by the 16-byte authentication tag. An empty part still has a tag. The caller owns the association with the attachment, the authorized key, part count and storage order. Never encrypt different bytes under the same key, IV prefix and index. Resend the saved ciphertext on retry.

`decryptAttachmentPart` defaults to `counter`. This policy requires v2 and authenticates the indexed part. With `allow-single-iv`, a missing version or v1 uses the supplied IV directly. A v2 read under that policy tries the indexed nonce first and can also authenticate with the supplied IV. A successful single-IV read establishes no index binding. Both policies reject other versions.

## Mutable records

A record revision uses `AF1:<nonce>:<payload>`. The nonce is a fresh base64 32-byte value. The payload is a base64 typed AWS text message with the header transform. Metadata holds `kekv = 2` and the record seed. New seeds are 48 random bytes. The mask is 48 bytes from HKDF-SHA-256 with the returned factor as input, the decoded seed as salt and UTF-8 `<domain>:archive-mask:v1:0` as info.

Each new revision gets a fresh nonce. Persist the ciphertext and returned encrypted metadata together. Reads of `AF1` require the factor for that nonce. Unprefixed records can contain an ordinary message or a fixed-mask header. When a seed is present, version 2 selects the fixed-mask candidate first. Both candidates require AWS authentication and the applicable text context. A read never converts the stored revision.

## Encoding and storage checklist

| Field | Representation | Source of the expected value |
| --- | --- | --- |
| `domain` | Nonempty well-formed string | Service configuration. Retain case except for the explicitly lowercased positional label. |
| Object ID and factory key name | Nonempty well-formed string of at most 512 JavaScript UTF-16 code units | Authorized host selection |
| `spaceID` in typed metadata and records | Decimal string | `String(options.spaceId)` for a non-negative safe integer |
| Part index | Zero-based integer. The indexed transform represents it in four bytes, big-endian. | Writer progress or original index requested by the host |
| `partSizes` | Ordered list of ciphertext byte lengths | Writer manifest. The host stores the list separately from the sealed metadata. |
| Factor response and request nonce | Canonical padded base64 of 32 bytes | Authorized provider and profile-specific request |
| `pinRevision` | Optional string supplied to the provider | Selected host revision. The storage protocol defines its meaning. |

The file size must be a non-negative safe integer no greater than 2³² parts of 10 MiB. The host should impose its own operational limits. The index representation determines this bound. Actual memory, storage and throughput limits depend on the deployment.

## Reader decisions

1. Obtain the trusted identity, ring and selected revision from the host. Authenticate the sealed metadata when the operation requires it.
2. Select the file or record profile using that metadata and, for records, the body prefix. The presence of `AF1:` commits the reader to nonce parsing and the provider path.
3. Use the required representation for the selected profile. The browser SDK authenticates the message. The codec checks the requested context before returning plaintext.
4. For file reads, verify the presence or absence of the positional field and the exact expected plaintext length. Release only the requested complete part. The host performs slicing and publication.

For an unprefixed record with a seed, the second candidate is available after a data or SDK failure in the first candidate. A typed identity mismatch or a closed scope ends that read. No read operation commits a format conversion.
