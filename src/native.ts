import type { RawAesKeyringWebCrypto } from '@aws-crypto/raw-aes-keyring-browser';
import {
  buildAlgorithmForKDF, getDecryptionHelper, WebCryptoAlgorithmSuite,
  WebCryptoDefaultCryptographicMaterialsManager,
} from '@aws-crypto/client-browser';
import type { Context } from './types.js';
import { check } from './internal.js';
import { deserializeFactory } from '@aws-crypto/serialize';
import { fromBase64, toBase64 } from '@smithy/util-base64';

const utf8 = new TextEncoder();
const parser = () => deserializeFactory(bytes => new TextDecoder().decode(bytes), WebCryptoAlgorithmSuite);

export function hasFileHeader(bytes: Uint8Array): boolean {
  return !!parser().deserializeMessageHeader(bytes, { maxEncryptedDataKeys: 8 });
}

export function importFileRecipient(bytes: Uint8Array) {
  check(bytes.length === 65);
  return crypto.subtle.importKey('raw', Uint8Array.from(bytes), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
}

export interface FileRange { url: string; start: number; total: number; size: number; count: number }

export async function sealArchivePart(bytes: Uint8Array, keyring: RawAesKeyringWebCrypto,
  expected: Context, domain: string, recipient: CryptoKey, transfer: string, index: number, plaintextLength: number, encryptedSize: number, file: FileRange) {
  check(recipient.type === 'public' && recipient.algorithm.name === 'ECDH'
    && (recipient.algorithm as EcKeyAlgorithm).namedCurve === 'P-256');
  const parsed = parser().deserializeMessageHeader(bytes, { maxEncryptedDataKeys: 8 });
  if (!parsed) throw new Error('Incomplete encrypted archive header');
  const { messageHeader: h, rawHeader, headerAuth } = parsed;
  if (!('suiteData' in h) || ![0x0478, 0x0578].includes(h.suiteId) || h.contentType !== 2
    || h.frameLength <= 0 || h.frameLength > 10 * 1024 * 1024 || h.messageId.length !== 32
    || h.encryptionContext.chunkBinding !== expected.chunkBinding
    || Object.entries(expected).some(([key, value]) => h.encryptionContext[key] !== value)) throw new Error('Archive part context mismatch');
  const suite = new WebCryptoAlgorithmSuite(h.suiteId);
  const material = await new WebCryptoDefaultCryptographicMaterialsManager(keyring).decryptMaterials({
    suite, encryptionContext: h.encryptionContext, encryptedDataKeys: h.encryptedDataKeys,
  });
  const helper = await getDecryptionHelper(material);
  try {
    // Validate the AWS key commitment and header tag before delegating any key.
    const decrypt = await helper.getDecryptInfo(h.messageId, h.suiteData);
    await decrypt(headerAuth.headerIv, rawHeader)(headerAuth.headerAuthTag);
    const base = material.getCryptoKey();
    if (!(base instanceof CryptoKey)) throw new Error('Unsupported archive key backend');
    const contentKey = await crypto.subtle.deriveKey(buildAlgorithmForKDF(suite, h.messageId) as HkdfParams,
      base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
    const ephemeral = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: recipient }, ephemeral.privateKey, 256));
    let transport: CryptoKey;
    try { transport = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']); }
    finally { shared.fill(0); }
    const envelope = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(),
      info: utf8.encode(domain.toLowerCase() + '.ios.file.v1/' + transfer) }, transport, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'encrypt']);
    const header = bytes.subarray(0, rawHeader.byteLength + headerAuth.headerAuthLength);
    // The unmasked EDK header stays within the worker and the selected native job.
    const headerIV = crypto.getRandomValues(new Uint8Array(12));
    const headerBox = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: headerIV,
      additionalData: utf8.encode(domain.toLowerCase() + '.ios.header.v1/' + transfer + '/' + index) }, envelope, header as BufferSource);
    const sealedHeader = new Uint8Array(headerIV.length + headerBox.byteLength);
    sealedHeader.set(headerIV); sealedHeader.set(new Uint8Array(headerBox), headerIV.length);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', sealedHeader));
    const signer = h.encryptionContext['aws-crypto-public-key'];
    const signing = signer ? fromBase64(signer) : new Uint8Array();
    if (signing.length !== (h.suiteId === 0x0578 ? 49 : 0)) throw new Error('Invalid archive signature key');
    const prefix = utf8.encode(domain.toLowerCase() + '.ios.part.v1/' + [transfer, index, h.frameLength, plaintextLength, encryptedSize, file.start, file.total, file.size, file.count].join('/') + '/');
    const urlHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(file.url)));
    const binding = Uint8Array.from([...prefix, ...urlHash, ...digest, ...h.messageId, ...signing]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.wrapKey('raw', contentKey, envelope, { name: 'AES-GCM', iv, additionalData: binding });
    return { sealedHeader: toBase64(sealedHeader), messageID: toBase64(h.messageId), frameLength: h.frameLength, plaintextLength,
      signingPublicKey: signer, encryptedSize, sealedKey: toBase64(Uint8Array.from([...iv, ...new Uint8Array(wrapped)])),
      peerKey: toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', ephemeral.publicKey))) };
  } finally { helper.dispose(); }
}

export async function fileRevision(transfer: string, id: string, sizes: readonly number[], revision?: string) {
  const bytes = utf8.encode(JSON.stringify([transfer, id, sizes, revision ?? '']));
  try { return toBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))); }
  finally { bytes.fill(0); }
}
