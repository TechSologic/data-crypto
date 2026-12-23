import type { Codec } from './codec.js';
import { metadataContext, snapshot } from './metadata.js';
import type { Metadata, NewRecordRef, RecordRef, RecordRevision } from './types.js';
import { check, decode, encode, FailureCode, identifier, utf8 } from './internal.js';
import { authorize, transformHeader } from './header.js';

async function record(codec: Codec, ref: RecordRef | NewRecordRef, signal: AbortSignal,
  allowUnmarked: boolean, initial?: Metadata) {
  const id = identifier(ref.id);
  const { encryptedMetadata, pinRevision } = ref;
  check(pinRevision === undefined || typeof pinRevision === 'string');
  const context = metadataContext(codec, { id, type: 'Records' });
  const textContext = { ...context, type: 'recordsData' };
  const spaceId = codec.options.spaceId;
  let stored;
  if (initial !== undefined) {
    check(!('encryptedMetadata' in ref));
    stored = { metadata: snapshot(initial), text: '', unmarked: false };
  } else {
    check(typeof encryptedMetadata === 'string');
    stored = await codec.openMetadata(encryptedMetadata, context, allowUnmarked);
  }
  const { metadata, text, unmarked } = stored;
  check(!signal.aborted, 'closed');
  check(metadata.kek === undefined || (typeof metadata.kek === 'string' && metadata.kek.length > 0));
  check(metadata.kekv === undefined || metadata.kekv === 1 || metadata.kekv === 2);
  const request = { id, spaceId, type: 'Records' as const, ...(pinRevision !== undefined && { pinRevision }) };

  async function mask(nonce: string) {
    check(metadata.kek);
    const raw = await authorize(codec, { ...request, nonce }, signal);
    let salt: Uint8Array<ArrayBuffer> | undefined;
    try {
      salt = decode(metadata.kek);
      check(salt.byteLength > 0);
      const key = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);
      const info = utf8(codec.options.domain + ':archive-mask:v1:0');
      return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, 384));
    } finally { raw.fill(0); salt?.fill(0); }
  }
  return { encryptedMetadata, metadata, metadataText: text, unmarked, textContext, metadataContext: context, mask };
}

async function transform(value: string, mask: Uint8Array<ArrayBuffer>) {
  try {
    const message = decode(value);
    await transformHeader(message, { kind: 'fixed', bytes: mask }, '', 0);
    return encode(message);
  } finally { mask.fill(0); }
}

export async function encryptRecord(codec: Codec, ref: RecordRef | NewRecordRef, text: string,
  signal: AbortSignal, allowUnmarked: boolean, initial?: Metadata): Promise<RecordRevision> {
  const state = await record(codec, ref, signal, allowUnmarked, initial);
  const { metadata } = state;
  const changed = !metadata.kek || metadata.kekv !== 2;
  if (!metadata.kek) {
    const seed = crypto.getRandomValues(new Uint8Array(48));
    try { metadata.kek = encode(seed); } finally { seed.fill(0); }
  }
  metadata.kekv = 2;
  const nonce = encode(crypto.getRandomValues(new Uint8Array(32)));
  const value = await codec.seal(text, state.textContext);
  const ciphertext = 'AF1:' + nonce + ':' + await transform(value, await state.mask(nonce));
  let encryptedMetadata = state.encryptedMetadata;
  if (encryptedMetadata === undefined || changed || state.unmarked) {
    const json = changed ? JSON.stringify(metadata) : state.metadataText;
    encryptedMetadata = await codec.seal(json, state.metadataContext);
  }
  return { ciphertext, encryptedMetadata };
}

export async function decryptRecord(codec: Codec, ref: RecordRef, ciphertext: string,
  signal: AbortSignal, allowUnmarked: boolean) {
  const { metadata, mask, textContext } = await record(codec, ref, signal, allowUnmarked);
  const open = (value: string) => codec.open(value, textContext, allowUnmarked);
  if (ciphertext.startsWith('AF1:')) {
    const nonce = ciphertext.slice(4, 48);
    check(ciphertext[48] === ':');
    decode(nonce, 32).fill(0);
    return open(await transform(ciphertext.slice(49), await mask(nonce)));
  }
  // Unprefixed records exist with and without a persisted header rewrite.
  if (!metadata.kek) return open(ciphertext);
  const rewritten = async () => open(await transform(ciphertext, decode(metadata.kek)));
  const plain = () => open(ciphertext);
  const [first, second] = metadata.kekv === 2 ? [rewritten, plain] : [plain, rewritten];
  try { return await first(); }
  catch (error) {
    if (error instanceof FailureCode && error.reason !== 'invalid-data') throw error;
    return second();
  }
}
