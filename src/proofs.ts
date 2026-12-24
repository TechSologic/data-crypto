import { decode, encode, utf8 } from './internal.js';

function base64url(bytes: Uint8Array) {
  return encode(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function unbase64url(text: string) {
  const normalized = text.replaceAll('-', '+').replaceAll('_', '/');
  return decode(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '='));
}

export function proofNonce() {
  return base64url(crypto.getRandomValues(new Uint8Array(16)));
}

export async function contentDigest(value: string | Uint8Array | ArrayBuffer, format: 'hex' | 'base64' | 'base64url') {
  const input = typeof value === 'string' ? utf8(value) : value;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', input as BufferSource));
  if (format === 'hex') return Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
  return format === 'base64url' ? base64url(digest) : encode(digest);
}

export async function createSigningKeys() {
  const keys = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair;
  const publicKey = base64url(new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey)));
  const raw = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keys.privateKey));
  try { return { publicKey, privateKeyPkcs8: base64url(raw) }; }
  finally { raw.fill(0); }
}

// Requests sort keys directly. Pointer records sort recursively before JSON
// serialization, which preserves JSON's own treatment of integer property names.
function requestJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(requestJson).join(',') + ']';
  const obj = value as Record<string, unknown>;
  return '{' + Object.keys(obj).sort().map(k => JSON.stringify(k) + ':' + requestJson(obj[k])).join(',') + '}';
}

function ordered(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(ordered);
  if (!value || typeof value !== 'object') return value;
  const output: Record<string, unknown> = {};
  for (const k of Object.keys(value).sort()) output[k] = ordered((value as Record<string, unknown>)[k]);
  return output;
}

function profile(serialize: (value: unknown) => string, format: 'hex' | 'base64url') {
  return Object.freeze({
    serialize,
    digest: (value: unknown) => contentDigest(serialize(value), format),
    async sign(privateKeyPkcs8: string, value: unknown) {
      const body = utf8(serialize(value));
      const raw = unbase64url(privateKeyPkcs8);
      try {
        const key = await crypto.subtle.importKey('pkcs8', raw, { name: 'Ed25519' }, false, ['sign']);
        return base64url(new Uint8Array(await crypto.subtle.sign('Ed25519', key, body)));
      } finally { raw.fill(0); }
    },
    async verify(publicKey: string, value: unknown, signature: string) {
      const body = utf8(serialize(value));
      const key = await crypto.subtle.importKey('spki', unbase64url(publicKey), { name: 'Ed25519' }, false, ['verify']);
      return crypto.subtle.verify('Ed25519', key, unbase64url(signature), body);
    },
  });
}

export const requestProof = profile(requestJson, 'hex');
export const pointerProof = profile(value => JSON.stringify(ordered(value)), 'base64url');

/** Generate an opaque, lowercase 128-bit token using the current runtime's random source. */
export function capabilityToken(source: Pick<Crypto, 'getRandomValues'> = crypto) {
  const bytes = source.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}
