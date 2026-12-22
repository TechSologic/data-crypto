import { RawAesKeyringWebCrypto as Ring } from '@aws-crypto/client-browser';
import type { RawAesKeyringWebCrypto } from '@aws-crypto/raw-aes-keyring-browser';
import { encryptRecord, decryptRecord } from './records.js';
import { Codec } from './codec.js';
import { beginFile, openFile } from './files.js';
import { check, identifier, run } from './internal.js';
import type { DataCrypto, DataOptions, Result } from './types.js';

function binaryContext(id: string) {
  return { archiveID: identifier(id), type: 'archiveData' };
}

/** Bind an existing keyring to the caller's authorization lifetime. */
export function bindKeyring(options: DataOptions, keyring: RawAesKeyringWebCrypto): Promise<Result<DataCrypto>> {
  return run(options.signal, async () => {
    check(keyring instanceof Ring);
    const codec = new Codec(options, keyring);
    const data: DataCrypto = {
      closed: codec.signal,
      close: codec.close,
      encryptString: (text, context) => run(codec.signal, () => codec.seal(text, context)),
      decryptString: (text, context, read) => run(codec.signal, () =>
        codec.open(text, context, read?.allowUnmarked === true)),
      encryptBinary: (id, input) => run(codec.signal, async () => {
        check(input instanceof Uint8Array);
        const copy = Uint8Array.from(input);
        try { return await codec.encrypt(copy, binaryContext(id)); }
        finally { copy.fill(0); }
      }),
      decryptBinary: (id, input) => run(codec.signal, async () => {
        check(input instanceof Uint8Array);
        return codec.decrypt(Uint8Array.from(input), binaryContext(id),
          actual => check(actual.chunkBinding === undefined, 'context-mismatch'));
      }),
      encryptRecord: (ref, text, read) => run(codec.signal, () =>
        encryptRecord(codec, ref, text, read?.allowUnmarked === true)),
      decryptRecord: (ref, ciphertext, read) => run(codec.signal, () =>
        decryptRecord(codec, ref, ciphertext, read?.allowUnmarked === true)),
      beginFile: (ref, metadata = {}) => run(codec.signal, () => beginFile(codec, ref, metadata)),
      openFile: (ref, metadata, read) => run(codec.signal, () =>
        openFile(codec, ref, metadata, read?.allowUnmarked === true)),
    };
    return Object.freeze(data);
  });
}
