import { md5 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { encode } from './internal.js';

/** Content-MD5 is for storage provider interoperability only. Never use it to authenticate data. */
export function contentMD5(bytes: Uint8Array) {
  const checksum = md5(bytes);
  return { md5Hex: bytesToHex(checksum), md5base64: encode(checksum) };
}

/** Update once per stored part, in order. Finish exactly once. */
export function createContentHash() {
  const hash = sha256.create();
  return Object.freeze({
    update(bytes: Uint8Array) { hash.update(bytes); },
    digest() { return bytesToHex(hash.digest()); },
    destroy() { hash.destroy(); },
  });
}

export function manifestDigest(bytes: Uint8Array) {
  return bytesToHex(sha256(bytes));
}
