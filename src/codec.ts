import type { RawAesKeyringWebCrypto } from '@aws-crypto/raw-aes-keyring-browser';
import { buildClient, CommitmentPolicy } from '@aws-crypto/client-browser';
import type { Context, DataOptions } from './types.js';
import { check, checkText, decode, encode, utf8 } from './internal.js';

const sdk = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
const VERSION = 'unolockObjectVersion';

function withoutBOM(text: string) { return text.replace(/^\uFEFF/, ''); }

export function captureOptions(options: DataOptions) {
  const { domain, spaceId, signal, factor, consumeTextBOM, bindFileParts } = options;
  checkText(domain);
  check(domain.length > 0);
  check(Number.isSafeInteger(spaceId) && spaceId >= 0);
  return Object.freeze({ domain, spaceId, signal, factor: factor?.bind(options), consumeTextBOM, bindFileParts });
}

function fields(context: Context): Record<string, string> {
  const copy = { ...context };
  for (const [key, value] of Object.entries(copy)) {
    checkText(key);
    checkText(value);
    check(key !== VERSION && key !== 'safeID');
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
  constructor(readonly options: ReturnType<typeof captureOptions>, ring: RawAesKeyringWebCrypto) {
    check(!options.signal?.aborted, 'closed');
    this.#ring = ring;
    options.signal?.addEventListener('abort', this.close, { once: true });
  }
  close = () => {
    this.#ring = undefined;
    this.options.signal?.removeEventListener('abort', this.close);
    this.#lifetime.abort();
  };
  get ring() {
    check(this.#ring, 'closed');
    return this.#ring;
  }

  // The browser SDK consumes a leading UTF-8 BOM in each header field.
  // Refuse new writes without changing how existing identities are read.
  checkWrite(context: Context) {
    const { keyName, keyNamespace } = this.ring;
    for (const field of [keyName, keyNamespace, this.options.domain]) check(!field.startsWith('\uFEFF'));
    for (const [name, value] of Object.entries(context)) {
      check(!name.startsWith('\uFEFF') && !value.startsWith('\uFEFF'));
    }
  }

  async encrypt(bytes: Uint8Array, context: Context) {
    check(bytes instanceof Uint8Array);
    this.checkWrite(context);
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
    checkText(text);
    const aad = context === undefined ? { safeID: this.options.domain }
      : { ...fields(context), safeID: this.options.domain, [VERSION]: '1' };
    const bytes = utf8(text);
    try { return encode(await this.encrypt(bytes, aad)); }
    finally { bytes.fill(0); }
  }

  async open(encoded: string, context?: Context, allowUnmarked = false) {
    const { text } = await this.openText(encoded, context, allowUnmarked);
    return this.options.consumeTextBOM === true ? withoutBOM(text) : text;
  }

  async openMetadata(encoded: string, context: Context, allowUnmarked: boolean) {
    const { text, unmarked } = await this.openText(encoded, context, allowUnmarked);
    // Older JSON readers consumed an optional UTF-8 byte order mark.
    const metadata = JSON.parse(withoutBOM(text));
    check(metadata && typeof metadata === 'object' && !Array.isArray(metadata));
    return { metadata, text, unmarked };
  }

  private async openText(encoded: string, context: Context | undefined, allowUnmarked: boolean) {
    const expected = context === undefined ? undefined : fields(context);
    let unmarked = false;
    const bytes = await this.decrypt(decode(encoded), { safeID: this.options.domain }, actual => {
      unmarked = actual[VERSION] === undefined;
      if (expected === undefined) {
        check(unmarked, 'context-mismatch');
        return;
      }
      if (unmarked && allowUnmarked) {
        for (const [key, value] of Object.entries(expected)) {
          if (Object.hasOwn(actual, key)) check(actual[key] === value, 'context-mismatch');
        }
        return;
      }
      check(actual[VERSION] === '1', 'context-mismatch');
      verify(actual, expected);
    });
    try { return { text: new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes), unmarked }; }
    finally { bytes.fill(0); }
  }
}
