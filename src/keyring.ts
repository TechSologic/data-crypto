import type { RawAesKeyringWebCrypto } from '@aws-crypto/raw-aes-keyring-browser';
import { RawAesKeyringWebCrypto as Ring, RawAesWrappingSuiteIdentifier } from '@aws-crypto/client-browser';
import { check, identifier } from './internal.js';
import type { KeySource } from './types.js';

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

export async function createKeyring(source: KeySource): Promise<RawAesKeyringWebCrypto> {
  const keyName = identifier(source.name);
  const masterKey = await importKey(source.key);
  return new Ring({ keyName, keyNamespace: 'aes-namespace', wrappingSuite, masterKey, utf8Sorting: true });
}
