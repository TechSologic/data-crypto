import { check, decode, encode, fail, utf8 } from './internal.js';
import type { FactorRequest } from './types.js';
import type { Codec } from './codec.js';

type Mask = { readonly kind: 'fixed'; readonly bytes: Uint8Array<ArrayBuffer> }
  | { readonly kind: 'indexed'; readonly key: CryptoKey };

/** File and record writers store independent 48-byte seeds. */
export function newStorageSeed() {
  const seed = crypto.getRandomValues(new Uint8Array(48));
  try { return encode(seed); } finally { seed.fill(0); }
}

async function signingKey(raw: Uint8Array<ArrayBuffer>) {
  try {
    return await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-384' }, false, ['sign']);
  } finally { raw.fill(0); }
}

export async function authorize(codec: Codec, request: FactorRequest, signal: AbortSignal) {
  const provider = codec.options.factor;
  check(provider, 'unavailable');
  check(!signal.aborted, 'closed');
  // A host may still be waiting on a network request when its session ends.
  let cancel!: () => void;
  const closed = new Promise<void>(resolve => { cancel = resolve; });
  signal.addEventListener('abort', cancel, { once: true });
  let value: string | void;
  try {
    value = await Promise.race([provider(Object.freeze(request), signal), closed]);
  } catch {
    fail(signal.aborted ? 'closed' : 'unavailable');
  } finally {
    signal.removeEventListener('abort', cancel);
  }
  check(!signal.aborted, 'closed');
  check(typeof value === 'string');
  return decode(value, 32);
}

export async function fileMask(codec: Codec, ref: Omit<FactorRequest, 'nonce'>,
  metadata: Record<string, unknown>, signal: AbortSignal): Promise<Mask | undefined> {
  const { kek, kekv } = metadata;
  if (!('kek' in metadata) && !('kekv' in metadata) && !('cloudIntegrity' in metadata)) return undefined;
  check(typeof kek === 'string');
  if (kekv === undefined || kekv === 1 || kekv === 2) {
    const bytes = decode(kek);
    check(bytes.length > 0);
    return { kind: 'fixed', bytes };
  }
  check(kekv === 3 || kekv === 4);
  const seed = decode(kek, 48);
  try {
    if (kekv === 3) return { kind: 'indexed', key: await signingKey(seed) };
    const nonce = encode(new Uint8Array(await crypto.subtle.digest('SHA-256', seed)));
    const key = await signingKey(await authorize(codec, { ...ref, nonce }, signal));
    const label = utf8(codec.options.domain + ':file-seed:v4');
    const input = new Uint8Array(label.length + seed.length);
    input.set(label);
    input.set(seed, label.length);
    try {
      const material = new Uint8Array(await crypto.subtle.sign('HMAC', key, input));
      return { kind: 'indexed', key: await signingKey(material) };
    } finally { input.fill(0); }
  } finally { seed.fill(0); }
}

// Storage profile for AWS Encryption SDK message format 2. Only wrapped key
// fields change. The SDK remains responsible for authentication and decryption.
function wrappedKeys(message: Uint8Array) {
  check(message.length >= 37 && message[0] === 2);
  const view = new DataView(message.buffer, message.byteOffset, message.byteLength);
  let cursor = 35; // version, algorithm ID and 32-byte message ID
  function uint16() {
    check(cursor + 2 <= message.length);
    const n = view.getUint16(cursor);
    cursor += 2;
    return n;
  }
  function field() {
    const n = uint16();
    const start = cursor;
    cursor += n;
    check(cursor <= message.length);
    return message.subarray(start, cursor);
  }
  field(); // encryption context
  const count = uint16();
  check(count > 0);
  const entries: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    field(); // provider ID
    field(); // provider info
    const wrapped = field();
    check(wrapped.length > 0);
    entries.push(wrapped);
  }
  return entries;
}

export async function transformHeader(message: Uint8Array, mask: Mask, domain: string, index: number) {
  const keys = wrappedKeys(message);
  let bytes: Uint8Array;
  if (mask.kind === 'indexed') {
    check(keys.length === 1 && keys[0]?.length === 48);
    check(Number.isInteger(index) && index >= 0 && index <= 0xffffffff);
    const label = utf8(domain + ':file-mask:v3');
    const input = new Uint8Array(label.length + 4 + 32);
    input.set(label);
    new DataView(input.buffer).setUint32(label.length, index, false);
    input.set(message.subarray(3, 35), label.length + 4);
    bytes = new Uint8Array(await crypto.subtle.sign('HMAC', mask.key, input));
  } else {
    bytes = mask.bytes;
  }
  try { applyMask(keys, bytes); }
  finally { if (mask.kind === 'indexed') bytes.fill(0); }
}

function applyMask(keys: Uint8Array[], bytes: Uint8Array) {
  check(bytes.length > 0);
  for (const key of keys) {
    for (let i = 0; i < key.length; i++) key[i] = key[i]! ^ bytes[i % bytes.length]!;
  }
}

/** A record mask belongs to one operation, including when decoding fails. */
export function transformRecordHeader(value: string, mask: Uint8Array) {
  let message: Uint8Array | undefined;
  try {
    message = decode(value);
    applyMask(wrappedKeys(message), mask);
    return encode(message);
  } finally { mask.fill(0); message?.fill(0); }
}

/** Fixed-mask storage only. The returned bytes still require SDK authentication. */
export function rewriteLegacyHeader(message: Uint8Array, kek?: string) {
  const keys = wrappedKeys(message);
  const bytes = kek === undefined || kek === '' ? crypto.getRandomValues(new Uint8Array(keys[0]!.length)) : decode(kek);
  try {
    applyMask(keys, bytes);
    return encode(bytes);
  } finally { bytes.fill(0); }
}

export function rewriteLegacyString(input: string, kek?: string) {
  const message = decode(input);
  try {
    const key = rewriteLegacyHeader(message, kek);
    return { data: encode(message), kek: key };
  } finally { message.fill(0); }
}
