import { check, decode, run } from './internal.js';

type Usage = 'encrypt' | 'decrypt';
type Attachment = { readonly iv: string; readonly v?: number };

function nonce(base: Uint8Array<ArrayBuffer>, index: number) {
  check(base.length === 12 && Number.isInteger(index) && index >= 0 && index <= 0xffffffff);
  const iv = base.slice();
  new DataView(iv.buffer).setUint32(8, index, false);
  return iv;
}

/** A fresh key and IV base belong to one attachment. Each index is written once. */
export function encryptAttachmentPart(key: CryptoKey, descriptor: Attachment, index: number, bytes: Uint8Array) {
  return run(undefined, async () => {
    check(descriptor.v === 2);
    const iv = nonce(decode(descriptor.iv), index);
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes as BufferSource));
  });
}

export function decryptAttachmentPart(key: CryptoKey, descriptor: Attachment, index: number,
  bytes: Uint8Array, compatibility: 'counter' | 'allow-single-iv' = 'counter') {
  return run(undefined, async () => {
    const base = decode(descriptor.iv);
    const open = async (iv: Uint8Array<ArrayBuffer>) =>
      new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, bytes as BufferSource));
    if (descriptor.v !== 2) {
      check(compatibility === 'allow-single-iv' && (descriptor.v === undefined || descriptor.v === 1));
      return open(base);
    }
    const iv = nonce(base, index);
    try { return await open(iv); }
    catch (error) {
      if (compatibility !== 'allow-single-iv') throw error;
      return open(base);
    }
  });
}

/** Convert a transferable key into a single-purpose, non-extractable handle. */
export async function receiveAttachmentKey(material: CryptoKey | JsonWebKey, usage: Usage, handles: boolean) {
  if (typeof CryptoKey !== 'undefined' && material instanceof CryptoKey) {
    check(handles && material.type === 'secret' && !material.extractable && material.algorithm.name === 'AES-GCM'
      && (material.algorithm as AesKeyAlgorithm).length === 256 && material.usages.length === 1 && material.usages[0] === usage);
    return material;
  }
  return crypto.subtle.importKey('jwk', material as JsonWebKey, 'AES-GCM', false, [usage]);
}

export async function attachmentEncryptionHandle(key: CryptoKey, assertCurrent?: () => void) {
  const bytes = new Uint8Array(await crypto.subtle.exportKey('raw', key));
  try {
    assertCurrent?.();
    return await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt']);
  }
  finally { bytes.fill(0); }
}

export function exportAttachmentKey(key: CryptoKey) {
  return crypto.subtle.exportKey('jwk', key);
}
