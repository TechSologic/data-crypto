import { RawAesKeyringWebCrypto as Ring, RawAesWrappingSuiteIdentifier } from '@aws-crypto/client-browser';
import { bindKeyring } from './aws.js';
import { check, fail, identifier, run } from './internal.js';
import type { DataCrypto, DataOptions, KeySource, Result } from './types.js';
export type * from './types.js';

const wrappingSuite = RawAesWrappingSuiteIdentifier.AES256_GCM_IV12_TAG16_NO_PADDING;
async function importKey(key: KeySource['key']) {
  if (key instanceof Uint8Array) {
    check(key.byteLength === 32);
    const copy = Uint8Array.from(key);
    try { return await Ring.importCryptoKey(copy, wrappingSuite); }
    finally { copy.fill(0); }
  }
  check(typeof CryptoKey !== 'undefined' && key instanceof CryptoKey && key.type === 'secret'
    && !key.extractable && key.algorithm.name === 'AES-GCM' && (key.algorithm as AesKeyAlgorithm).length === 256
    && key.usages.includes('encrypt') && key.usages.includes('decrypt'));
  return key;
}

/** Create a single-scope data service from an authorized key. */
export function createDataCrypto(options: DataOptions, source: KeySource): Promise<Result<DataCrypto>> {
  const config = { ...options };
  return run(config.signal, async () => {
    const keyName = identifier(source.name);
    const masterKey = await importKey(source.key);
    const ring = new Ring({ keyName, keyNamespace: 'aes-namespace', wrappingSuite, masterKey });
    const result = await bindKeyring(config, ring);
    if (!result.ok) fail(result.reason);
    return result.value;
  });
}
