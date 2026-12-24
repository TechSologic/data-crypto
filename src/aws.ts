import type { RawAesKeyringWebCrypto } from '@aws-crypto/raw-aes-keyring-browser';
import type { Codec } from './codec.js';
import { openService } from './service.js';
import { check, run } from './internal.js';
import { createKeyring } from './keyring.js';
import { storedReader, storedWriter, type FileFields, type StoredFileRef } from './files.js';
import type { DataCrypto, DataOptions, KeySource, Result } from './types.js';

export { createKeyring };
export { fileRevision, hasFileHeader, importFileRecipient } from './native.js';
export { rewriteLegacyHeader, rewriteLegacyString } from './header.js';
export type { FileDelivery, FileFields, StoredFileRef } from './files.js';
export type { FileRange } from './native.js';
export type StoredFileReader = Awaited<ReturnType<typeof storedReader>>;
export type StoredFileWriter = Awaited<ReturnType<typeof storedWriter>>;

function storage(codec: Codec) {
  return {
    beginStoredFile: (ref: StoredFileRef) => run(codec.signal, () => storedWriter(codec, ref, codec.signal)),
    openStoredFile: (ref: StoredFileRef, fields: FileFields) => run(codec.signal, () =>
      storedReader(codec, ref, fields, codec.signal)),
  };
}

export type KeyringData = DataCrypto & ReturnType<typeof storage>;

/** Bind an authorized ring. Stored-file methods require host-authenticated metadata. */
export function bindKeyring(options: DataOptions, keyring: RawAesKeyringWebCrypto): Promise<Result<KeyringData>> {
  return openService(options, () => keyring, storage);
}

/** Own the installed keys and borrowed bindings for one authorized session. */
export class KeyringScopes {
  readonly #imports = new Map<number, symbol>();
  readonly #bindings = new Map<number | undefined, {
    ring: RawAesKeyringWebCrypto;
    installed: boolean;
    lifetime: AbortController;
    binding?: Promise<Result<KeyringData>>;
  }>();
  readonly #options: Omit<DataOptions, 'signal' | 'spaceId'>;

  constructor(options: Omit<DataOptions, 'signal' | 'spaceId'>) {
    const { domain, consumeTextBOM, bindFileParts, factor } = options;
    this.#options = Object.freeze({ domain, ...(consumeTextBOM !== undefined && { consumeTextBOM }),
      ...(bindFileParts !== undefined && { bindFileParts }), ...(factor && { factor }) });
  }

  /** Import a borrowed key. A pending import cannot replace a newer install or survive removal. */
  install(spaceId: number, source: KeySource): Promise<Result<void>> {
    return run(undefined, async () => {
      check(Number.isSafeInteger(spaceId) && spaceId >= 0);
      const operation = Symbol();
      this.#imports.set(spaceId, operation);
      try {
        const ring = await createKeyring(source);
        check(this.#imports.get(spaceId) === operation, 'closed');
        this.#replace(spaceId, ring, true);
      } finally {
        if (this.#imports.get(spaceId) === operation) this.#imports.delete(spaceId);
      }
    });
  }

  /** An installed key takes precedence. A borrowed default never satisfies a required space key. */
  async forSpace(spaceId: number | undefined, fallback?: RawAesKeyringWebCrypto, factor?: DataOptions['factor']): Promise<Result<KeyringData>> {
    const current = this.#bindings.get(spaceId);
    if (current?.installed) return this.bind(spaceId, current.ring, factor);
    if (!fallback) return { ok: false, reason: 'unavailable' };
    return this.bind(spaceId, fallback, factor);
  }

  #replace(spaceId: number | undefined, ring: RawAesKeyringWebCrypto, installed: boolean) {
    const previous = this.#bindings.get(spaceId);
    const scope = { ring, installed, lifetime: new AbortController() };
    this.#bindings.set(spaceId, scope);
    previous?.lifetime.abort();
    return scope;
  }

  async bind(spaceId: number | undefined, ring: RawAesKeyringWebCrypto, factor?: DataOptions['factor']): Promise<Result<KeyringData>> {
    let scope = this.#bindings.get(spaceId);
    if (scope?.ring !== ring) {
      if (scope?.installed) return { ok: false, reason: 'invalid-state' };
      scope = this.#replace(spaceId, ring, false);
    }
    const signal = scope.lifetime.signal;
    const bind = () => bindKeyring({ ...this.#options, spaceId: spaceId ?? 0, signal, ...(factor && { factor }) }, ring);
    // A request-specific provider must never be retained by another operation.
    const result = await (factor ? bind() : scope.binding ??= bind());
    if (result.ok && result.value.closed.aborted) return { ok: false, reason: 'closed' };
    return result;
  }

  remove(spaceId: number | undefined) {
    if (spaceId !== undefined) this.#imports.delete(spaceId);
    const scope = this.#bindings.get(spaceId);
    this.#bindings.delete(spaceId);
    scope?.lifetime.abort();
  }

  clear() {
    this.#imports.clear();
    const retired = [...this.#bindings.values()];
    this.#bindings.clear();
    for (const scope of retired) scope.lifetime.abort();
  }
}
