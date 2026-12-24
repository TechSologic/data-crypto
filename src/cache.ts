import { encode, utf8 } from './internal.js';

const hex = (bytes: ArrayBuffer) => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');

/** Domain-separated opaque cache addresses and independently authenticated ciphertext blocks. */
export class CacheAuthenticator {
  private constructor(private readonly key: CryptoKey) {}

  static async create(root: CryptoKey, domain: string) {
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256',
      salt: utf8(domain + ' device archive cache v1'), info: utf8('block authentication and opaque addresses') },
      root, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
    return new CacheAuthenticator(key);
  }

  private sign(fields: readonly (string | number)[]) {
    return crypto.subtle.sign('HMAC', this.key, utf8(JSON.stringify(fields)));
  }

  async address(fields: readonly (string | number)[]) {
    return hex(await this.sign(fields));
  }

  /** Only an authorized native reader needs the encoded per-entry key. */
  async part(entry: string, transfer = false) {
    const secret = new Uint8Array(await this.sign(['part-mac', entry]));
    try {
      const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      return {
        ...(transfer && { encoded: encode(secret) }),
        async tag(index: number, size: number, bytes: Uint8Array<ArrayBuffer>) {
          const hash = hex(await crypto.subtle.digest('SHA-256', bytes));
          return hex(await crypto.subtle.sign('HMAC', key, utf8(index + '/' + size + '/' + hash)));
        },
      };
    } finally { secret.fill(0); }
  }
}
