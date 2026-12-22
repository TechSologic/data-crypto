import { buildClient, CommitmentPolicy, type RawAesKeyringWebCrypto } from '@aws-crypto/client-browser';
import type { Context, DataOptions } from './types.js';
import { check, decode, encode, utf8 } from './internal.js';

const sdk = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
const VERSION = 'unolockObjectVersion';

function fields(context: Context): Record<string, string> {
  const copy = { ...context };
  for (const [key, value] of Object.entries(copy)) {
    check(key !== VERSION && key !== 'safeID' && typeof value === 'string');
  }
  return copy;
}

function verify(actual: Context, expected: Context) {
  for (const [key, value] of Object.entries(expected)) {
    check(Object.hasOwn(actual, key) && actual[key] === value, 'context-mismatch');
  }
}

/** A codec instance has exactly one keyring. It cannot fall back to another scope. */
export class Codec {
  #ring: RawAesKeyringWebCrypto | undefined;
  readonly #lifetime = new AbortController();
  readonly signal = this.#lifetime.signal;
  readonly options: DataOptions;
  constructor(options: DataOptions, ring: RawAesKeyringWebCrypto) {
    check(options && typeof options.domain === 'string' && options.domain.length > 0);
    check(Number.isSafeInteger(options.spaceId) && options.spaceId >= 0);
    check(!options.signal?.aborted, 'closed');
    this.options = Object.freeze({ ...options });
    this.#ring = ring;
    options.signal?.addEventListener('abort', this.close, { once: true });
  }
  close = () => {
    this.#ring = undefined;
    this.options.signal?.removeEventListener('abort', this.close);
    this.#lifetime.abort();
  };
  private get ring() {
    check(this.#ring, 'closed');
    return this.#ring;
  }

  async encrypt(bytes: Uint8Array, context: Context) {
    check(bytes instanceof Uint8Array);
    const { result } = await sdk.encrypt(this.ring, bytes, { encryptionContext: { ...context } });
    check(!this.signal.aborted, 'closed');
    return result;
  }

  async decrypt(bytes: Uint8Array, context: Context, verifyExtra?: (actual: Context) => void) {
    check(bytes instanceof Uint8Array);
    const { plaintext, messageHeader } = await sdk.decrypt(this.ring, bytes);
    try {
      check(!this.signal.aborted, 'closed');
      verify(messageHeader.encryptionContext, context);
      verifyExtra?.(messageHeader.encryptionContext);
      return plaintext;
    } catch (e) { plaintext.fill(0); throw e; }
  }

  async seal(text: string, context?: Context) {
    check(typeof text === 'string');
    const aad = context === undefined ? { safeID: this.options.domain }
      : { ...fields(context), safeID: this.options.domain, [VERSION]: '1' };
    const bytes = utf8(text);
    try { return encode(await this.encrypt(bytes, aad)); }
    finally { bytes.fill(0); }
  }

  async open(encoded: string, context?: Context, allowUnmarked = false) {
    const expected = context === undefined ? undefined : fields(context);
    const bytes = await this.decrypt(decode(encoded), { safeID: this.options.domain }, actual => {
      if (expected === undefined) {
        check(actual[VERSION] === undefined, 'context-mismatch');
        return;
      }
      if (actual[VERSION] === undefined && allowUnmarked) return;
      check(actual[VERSION] === '1', 'context-mismatch');
      verify(actual, expected);
    });
    try { return new TextDecoder().decode(bytes); }
    finally { bytes.fill(0); }
  }
}
