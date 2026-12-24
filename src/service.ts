import { RawAesKeyringWebCrypto as Ring } from '@aws-crypto/client-browser';
import { encryptRecord, decryptRecord } from './records.js';
import { readMetadata, updateMetadata } from './metadata.js';
import { Codec, captureOptions } from './codec.js';
import { beginFile, openFile } from './files.js';
import { check, identifier, run } from './internal.js';
import type { DataCrypto, DataOptions, Result } from './types.js';

function binaryContext(id: string) {
  return { archiveID: identifier(id), type: 'archiveData' };
}

function operation<T>(scope: AbortSignal, ref: { readonly signal?: AbortSignal },
  work: (signal: AbortSignal) => Promise<T>): Promise<Result<T>> {
  const signal = ref?.signal;
  if (signal === undefined) return run(scope, () => work(scope));
  if (!(signal instanceof AbortSignal)) return Promise.resolve({ ok: false, reason: 'invalid-data' });
  if (typeof AbortSignal.any !== 'function') return Promise.resolve({ ok: false, reason: 'unavailable' });
  const joined = AbortSignal.any([scope, signal]);
  return run(joined, () => work(joined));
}

/** Capture host options once, before either entry point can yield. */
export function openService<T extends object = object>(options: DataOptions, getRing: () => Ring | Promise<Ring>,
  adapter?: (codec: Codec) => T): Promise<Result<DataCrypto & T>> {
  let scope;
  try { scope = captureOptions(options); }
  catch { return Promise.resolve({ ok: false, reason: 'invalid-data' }); }
  return run(scope.signal, async () => {
    const keyring = await getRing();
    check(keyring instanceof Ring);
    const codec = new Codec(scope, keyring);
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
      readMetadata: (ref, sealed, read) => run(codec.signal, () =>
        readMetadata(codec, ref, sealed, read?.allowUnmarked === true)),
      updateMetadata: (ref, sealed, fields, read) => run(codec.signal, () =>
        updateMetadata(codec, ref, sealed, fields, read?.allowUnmarked === true)),
      createRecord: (ref, text, metadata = {}) => operation(codec.signal, ref, signal =>
        encryptRecord(codec, ref, text, signal, false, metadata)),
      encryptRecord: (ref, text, read) => operation(codec.signal, ref, signal =>
        encryptRecord(codec, ref, text, signal, read?.allowUnmarked === true)),
      decryptRecord: (ref, ciphertext, read) => operation(codec.signal, ref, signal =>
        decryptRecord(codec, ref, ciphertext, signal, read?.allowUnmarked === true)),
      beginFile: (ref, metadata = {}) => operation(codec.signal, ref, signal => beginFile(codec, ref, metadata, signal)),
      openFile: (ref, metadata, read) => operation(codec.signal, ref, signal =>
        openFile(codec, ref, metadata, read?.allowUnmarked === true, signal)),
    };
    return Object.freeze(Object.assign(data, adapter?.(codec)));
  });
}
