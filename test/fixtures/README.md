# UnoLock reader fixtures

`unolock.json` contains synthetic ciphertext produced outside this package.
Keep these bytes fixed so a writer change cannot hide a reader regression.
Add new samples alongside them when another historical format is identified.

The managed [release manifest](https://safe.unolock.com/transparency/2.0.5-20261217T232929Z-b62127042cdbfa8641507e8c45e7247ff067a738/index.json)
identified client `b6212704` and worker `9503b57`. The client was assembled
from its pinned shared source `e1c0394c` and managed overlays. Its
`SafeCrypto` produced the standalone text, binary and typed metadata.
The AF1 cases came from `FileService.sendData` using the worker message
channel, an in-memory upload and a synthetic factor provider. The expected
compressed value is the exact string passed back to the host for decompression.

| Worker source | Samples |
| --- | --- |
| `744f32b` | Cloud file before KEKs and plain unmarked Records |
| `f404ec7` | Local file with an unversioned mask and a plain Records body with a separately saved seed |
| `4acc50a` | Shared Cloud file and fixed-mask Records with unmarked metadata |
| `c461509` | Local file with positional binding and fixed-mask Records with typed metadata |
| `ff1b6f8` | Shared Cloud file with a v3 seed and positional binding |
| `9503b57` | Local and Cloud v4 files, plain and compressed AF1 Records, and two explicit byte order mark cases |

The earlier samples use the listed workers' `SafeCrypto` methods with the
release worker's dependency lock. The 2024 sources predate a checked-in
lockfile. All writers ran locally with synthetic keys and AWS Encryption SDK
4.2.4. No customer data or deployed sessions were used.

Files and binary objects contain bytes 0 through 36. Part 1 samples contain
only the final 37-byte part following a 10 MiB first part. Space 0 uses
`clientDataKey` and bytes 0 through 31. Space 9 uses `sharedSpaceKey:9` and
bytes 9 through 40. The recorded factor responses are test values for the
exact request including its nonce.

The byte order mark samples deliberately include one leading U+FEFF before
the text, JSON or compressed string. The release reader consumed it. Ordinary
Records serialization does not add it. Only samples with domain-only metadata
or bodies opt into `allowUnmarked` for archive reads.
