import { check, decode, encode, fail, identifier, run, utf8 } from './internal.js';
import type { Codec } from './codec.js';
import { fileMask, transformHeader } from './header.js';
import type { Context, FileReader, FileRef, FileWriter } from './types.js';

const PART_SIZE = 10 * 1024 * 1024;
type Metadata = Record<string, unknown>;

function reference(ref: FileRef) {
  const { id, type, size, pinRevision } = ref;
  identifier(id);
  check(type === 'Cloud' || type === 'Local');
  check(Number.isSafeInteger(size) && size >= 0 && size <= PART_SIZE * 0x100000000);
  check(pinRevision === undefined || typeof pinRevision === 'string');
  return { id, type, size, ...(pinRevision !== undefined && { pinRevision }) };
}
function metadataContext(codec: Codec, ref: FileRef) {
  return { type: 'archiveMetadata', archiveID: ref.id, spaceID: String(codec.options.spaceId), archiveType: ref.type };
}
function count(ref: FileRef) { return Math.max(1, Math.ceil(ref.size / PART_SIZE)); }
function length(ref: FileRef, index: number) {
  check(Number.isInteger(index) && index >= 0 && index < count(ref));
  return Math.min(PART_SIZE, ref.size - index * PART_SIZE);
}
function binding(metadata: Metadata, ref: FileRef) {
  const value = metadata.cloudIntegrity;
  if (value === undefined) return undefined;
  check(value && typeof value === 'object' && 'version' in value && value.version === 1
    && 'generation' in value && typeof value.generation === 'string' && value.generation.length > 0
    && 'size' in value && value.size === ref.size && 'chunkSize' in value && value.chunkSize === PART_SIZE);
  decode(value.generation, 32).fill(0);
  return value.generation;
}

async function transfer(codec: Codec, ref: FileRef, metadata: Metadata) {
  const generation = binding(metadata, ref);
  const life = new AbortController();
  const signal = life.signal;
  let mask: Awaited<ReturnType<typeof fileMask>>;
  function close() {
    codec.signal.removeEventListener('abort', close);
    if (mask?.kind === 'fixed') mask.bytes.fill(0);
    mask = undefined;
    life.abort();
  }
  check(!codec.signal.aborted, 'closed');
  codec.signal.addEventListener('abort', close, { once: true });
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
  allowUnmarked: boolean): Promise<FileReader> {
  const ref = reference(input);
  const plain = await codec.open(encryptedMetadata, metadataContext(codec, ref), allowUnmarked);
  const metadata = JSON.parse(plain);
  check(metadata && typeof metadata === 'object' && !Array.isArray(metadata));
  const state = await transfer(codec, ref, metadata);
  return Object.freeze({
    close: state.close,
    decryptPart(index: number, ciphertext: Uint8Array) {
      return run(state.signal, async () => {
        const expected = length(ref, index);
        check(ciphertext instanceof Uint8Array);
        const copy = Uint8Array.from(ciphertext);
        await state.transform(copy, index);
        const context = await state.context(index);
        const plain = await codec.decrypt(copy, context, actual => {
          check(actual.chunkBinding === context.chunkBinding, 'context-mismatch');
        });
        if (plain.length !== expected) { plain.fill(0); fail('invalid-data'); }
        return plain;
      });
    },
  });
}

export async function beginFile(codec: Codec, input: FileRef, extra: Readonly<Metadata>): Promise<FileWriter> {
  const ref = reference(input);
  check(extra && typeof extra === 'object' && !Array.isArray(extra));
  check(Object.getPrototypeOf(extra) === Object.prototype || Object.getPrototypeOf(extra) === null);
  const metadata: Metadata = JSON.parse(JSON.stringify(extra));
  check(metadata && typeof metadata === 'object' && !Array.isArray(metadata));
  for (const field of ['kek', 'kekv', 'cloudIntegrity']) check(!(field in metadata));
  const seed = crypto.getRandomValues(new Uint8Array(48));
  try { metadata.kek = encode(seed); } finally { seed.fill(0); }
  metadata.kekv = 4;
  if (codec.options.bindFileParts !== false) {
    metadata.cloudIntegrity = { version: 1, generation: encode(crypto.getRandomValues(new Uint8Array(32))),
      size: ref.size, chunkSize: PART_SIZE };
  }
  const state = await transfer(codec, ref, metadata);
  const sizes: number[] = [];
  let busy = false;
  return Object.freeze({
    partSize: PART_SIZE,
    close: state.close,
    encryptNext(plaintext: Uint8Array) {
      return run(state.signal, async () => {
        check(!busy && sizes.length < count(ref), 'invalid-state');
        const index = sizes.length;
        check(plaintext instanceof Uint8Array && plaintext.length === length(ref, index));
        busy = true;
        const copy = Uint8Array.from(plaintext);
        try {
          const ciphertext = await codec.encrypt(copy, await state.context(index));
          await state.transform(ciphertext, index);
          sizes.push(ciphertext.length);
          return { index, ciphertext };
        } finally { copy.fill(0); busy = false; }
      });
    },
    finish() {
      return run(codec.signal, async () => {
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
