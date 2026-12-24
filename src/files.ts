import { check, decode, encode, fail, identifier, run, utf8 } from './internal.js';
import { metadataContext, snapshot } from './metadata.js';
import type { Codec } from './codec.js';
import { sealArchivePart, type FileRange } from './native.js';
import { fileMask, newStorageSeed, transformHeader } from './header.js';
import type { Context, FileReader, FileRef, FileWriter } from './types.js';

const PART_SIZE = 10 * 1024 * 1024;
type Metadata = Record<string, unknown>;

export type StoredFileRef = Omit<FileRef, 'size' | 'signal'> & { readonly size?: number };
export interface FileFields {
  readonly kek?: string;
  readonly kekv?: number;
  readonly cloudIntegrity?: { readonly version: number; readonly generation: string; readonly size: number; readonly chunkSize: number };
}
export interface FileDelivery {
  readonly recipient: CryptoKey;
  readonly transfer: string;
  readonly plaintextLength: number;
  readonly encryptedSize: number;
  readonly range: FileRange;
}

function reference(ref: StoredFileRef, allowUnknown = false) {
  const { id, type, size, pinRevision } = ref;
  identifier(id);
  check(type === 'Cloud' || type === 'Local');
  check(size === undefined ? allowUnknown : Number.isSafeInteger(size) && size >= 0 && size <= PART_SIZE * 0x100000000);
  check(pinRevision === undefined || typeof pinRevision === 'string');
  return { id, type, ...(size !== undefined && { size }), ...(pinRevision !== undefined && { pinRevision }) };
}
function count(ref: StoredFileRef) {
  return ref.size === undefined ? 0x100000000 : Math.max(1, Math.ceil(ref.size / PART_SIZE));
}
function length(ref: StoredFileRef, index: number) {
  check(Number.isInteger(index) && index >= 0 && index < count(ref));
  return ref.size === undefined ? undefined : Math.min(PART_SIZE, ref.size - index * PART_SIZE);
}
function binding(metadata: Metadata, ref: StoredFileRef) {
  const value = metadata.cloudIntegrity;
  if (value === undefined) return undefined;
  check(ref.size !== undefined && value && typeof value === 'object' && 'version' in value && value.version === 1
    && 'generation' in value && typeof value.generation === 'string' && value.generation.length > 0
    && 'size' in value && value.size === ref.size && 'chunkSize' in value && value.chunkSize === PART_SIZE);
  decode(value.generation, 32).fill(0);
  return value.generation;
}

async function transfer(codec: Codec, ref: StoredFileRef, metadata: Metadata, parent: AbortSignal) {
  const generation = binding(metadata, ref);
  const life = new AbortController();
  const signal = life.signal;
  let mask: Awaited<ReturnType<typeof fileMask>>;
  function close() {
    parent.removeEventListener('abort', close);
    if (mask?.kind === 'fixed') mask.bytes.fill(0);
    mask = undefined;
    life.abort();
  }
  check(!parent.aborted, 'closed');
  parent.addEventListener('abort', close, { once: true });
  try {
    const { id, type, pinRevision } = ref;
    mask = await fileMask(codec, {
      id, type, spaceId: codec.options.spaceId, ...(pinRevision !== undefined && { pinRevision }),
    }, metadata, signal);
    check(!signal.aborted, 'closed');
  } catch (e) { close(); throw e; }

  async function context(index: number): Promise<Context> {
    const base = { archiveID: ref.id, type: 'archiveData' };
    if (generation === undefined) return base;
    const label = codec.options.domain.toLowerCase() + '-cloud-part-v1';
    const input = utf8(JSON.stringify([label, ref.id, generation, ref.size, PART_SIZE, index]));
    return { ...base, chunkBinding: encode(new Uint8Array(await crypto.subtle.digest('SHA-256', input))) };
  }

  async function transform(bytes: Uint8Array, index: number) {
    check(!signal.aborted, 'closed');
    if (mask) await transformHeader(bytes, mask, codec.options.domain, index);
    check(!signal.aborted, 'closed');
  }
  return { signal, close, context, transform };
}

export async function openFile(codec: Codec, input: FileRef, encryptedMetadata: string,
  allowUnmarked: boolean, parent: AbortSignal): Promise<FileReader> {
  const ref = reference(input);
  const { metadata } = await codec.openMetadata(encryptedMetadata, metadataContext(codec, ref), allowUnmarked);
  const reader = await storedReader(codec, ref, metadata, parent);
  return Object.freeze({ close: reader.close, decryptPart: reader.decryptPart });
}

export async function storedReader(codec: Codec, input: StoredFileRef, fields: FileFields, parent: AbortSignal) {
  const ref = reference(input, true);
  const state = await transfer(codec, ref, { ...fields }, parent);
  return Object.freeze({
    close: state.close,
    decryptPart(index: number, ciphertext: Uint8Array) {
      return run(state.signal, async () => {
        const expected = length(ref, index);
        check(ciphertext instanceof Uint8Array);
        const copy = Uint8Array.from(ciphertext);
        try {
          await state.transform(copy, index);
          const context = await state.context(index);
          const plain = await codec.decrypt(copy, context, actual => {
            check(actual.chunkBinding === context.chunkBinding, 'context-mismatch');
          });
          if (expected !== undefined && plain.length !== expected) { plain.fill(0); fail('invalid-data'); }
          return plain;
        } finally { copy.fill(0); }
      });
    },
    sealPart(index: number, header: Uint8Array, delivery: FileDelivery) {
      return run(state.signal, async () => {
        const expected = length(ref, index);
        const { recipient, transfer, plaintextLength, encryptedSize } = delivery;
        const range = { ...delivery.range };
        check(expected === undefined || (expected === plaintextLength && ref.size === range.size && count(ref) === range.count));
        check(header instanceof Uint8Array);
        const copy = Uint8Array.from(header);
        try {
          await state.transform(copy, index);
          return await sealArchivePart(copy, codec.ring, await state.context(index), codec.options.domain,
            recipient, transfer, index, plaintextLength, encryptedSize, range);
        } finally { copy.fill(0); }
      });
    },
  });
}

async function writer(codec: Codec, ref: StoredFileRef, metadata: Metadata, parent: AbortSignal) {
  codec.checkWrite(metadataContext(codec, ref));
  metadata.kek = newStorageSeed();
  metadata.kekv = 4;
  if (codec.options.bindFileParts !== false) {
    check(ref.size !== undefined);
    metadata.cloudIntegrity = { version: 1, generation: encode(crypto.getRandomValues(new Uint8Array(32))),
      size: ref.size, chunkSize: PART_SIZE };
  }
  const state = await transfer(codec, ref, metadata, parent);
  const sizes: number[] = [];
  let busy = false;
  return Object.freeze({
    partSize: PART_SIZE,
    fields: Object.freeze({ ...metadata }) as FileFields,
    close: state.close,
    encryptNext(plaintext: Uint8Array) {
      return run(state.signal, async () => {
        check(!busy && sizes.length < count(ref), 'invalid-state');
        const index = sizes.length;
        const expected = length(ref, index);
        check(plaintext instanceof Uint8Array && (expected === undefined ? plaintext.length <= PART_SIZE : plaintext.length === expected));
        busy = true;
        let copy: Uint8Array | undefined;
        try {
          copy = Uint8Array.from(plaintext);
          const ciphertext = await codec.encrypt(copy, await state.context(index));
          await state.transform(ciphertext, index);
          sizes.push(ciphertext.length);
          return { index, ciphertext };
        } finally { copy?.fill(0); busy = false; }
      });
    },
    finish() {
      return run(parent, async () => {
        check(!state.signal.aborted, 'closed');
        check(!busy && sizes.length === count(ref), 'invalid-state');
        busy = true;
        try {
          const encryptedMetadata = await codec.seal(JSON.stringify(metadata), metadataContext(codec, ref));
          check(!state.signal.aborted, 'closed');
          return { encryptedMetadata, partSizes: Object.freeze([...sizes]) };
        } finally { state.close(); }
      });
    },
  });
}

/** Hosts with their own authenticated metadata envelope take custody of the storage fields. */
export async function storedWriter(codec: Codec, input: StoredFileRef, parent: AbortSignal) {
  const ref = reference(input, codec.options.bindFileParts === false);
  const { fields, close, encryptNext } = await writer(codec, ref, {}, parent);
  return Object.freeze({ fields, close, encryptNext, partCount: ref.size === undefined ? undefined : count(ref) });
}

export async function beginFile(codec: Codec, input: FileRef, extra: Readonly<Metadata>,
  parent: AbortSignal): Promise<FileWriter> {
  const ref = reference(input);
  const { close, encryptNext, finish, partSize } = await writer(codec, ref, snapshot(extra), parent);
  return Object.freeze({ close, encryptNext, finish, partSize });
}
