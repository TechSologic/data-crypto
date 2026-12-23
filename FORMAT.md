# Storage formats

The format version lives in the data. Package versions are independent. Reads leave stored bytes unchanged.

## AWS messages

The AWS Encryption SDK browser client uses `REQUIRE_ENCRYPT_REQUIRE_DECRYPT` and a raw AES keyring. The factory uses namespace `aes-namespace`, the supplied name and `AES256_GCM_IV12_TAG16_NO_PADDING`. The AWS client handles message encryption, key wrapping, authentication and decryption.

Text is UTF-8 inside a base64-encoded AWS message. Binary output is the AWS message as bytes. Context values are strings. The SDK adds its own fields. Readers require the expected application fields to match.

| Payload | Required application context |
| --- | --- |
| Domain-only text | `safeID = domain`, no object version |
| Typed text | `safeID = domain`, `unolockObjectVersion = "1"`, supplied fields |
| Sealed metadata | Typed text with `type = archiveMetadata`, `archiveID`, decimal `spaceID` and `archiveType` |
| Record body | Same identity with `archiveType = Records` and `type = recordsData` |
| Binary object | `type = archiveData` and `archiveID`, no `chunkBinding` |
| File part | Binary identity and the `chunkBinding` specified by the metadata, if present |

`safeID` and `unolockObjectVersion` are reserved wire fields. A typed read accepts a missing marker only with `allowUnmarked: true`. That option preserves the domain check and never ignores a present marker. A domain-only read rejects a marked message.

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

## Mutable records

A record revision uses `AF1:<nonce>:<payload>`. The nonce is a fresh base64 32-byte value. The payload is a base64 typed AWS text message with the header transform. Metadata holds `kekv = 2` and the record seed. New seeds are 48 random bytes. The mask is 48 bytes from HKDF-SHA-256 with the returned factor as input, the decoded seed as salt and UTF-8 `<domain>:archive-mask:v1:0` as info.

Each new revision gets a fresh nonce. Persist the ciphertext and returned encrypted metadata together. Reads of `AF1` require the factor for that nonce. Unprefixed records can contain an ordinary message or a fixed-mask header. When a seed is present, version 2 selects the fixed-mask candidate first. Both candidates require AWS authentication and the applicable text context. A read never converts the stored revision.
