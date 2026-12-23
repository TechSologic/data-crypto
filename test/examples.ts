import { createDataCrypto, type DataCrypto, type DataOptions, type FileRef, type Result } from '@techsologic/data-crypto';
import { bindKeyring } from '@techsologic/data-crypto/aws';

export function openCollection(key: CryptoKey, lifetime: AbortSignal, factor: NonNullable<DataOptions['factor']>) {
  return createDataCrypto({ domain: 'Example', spaceId: 4, signal: lifetime, factor },
    { name: 'collection:4', key });
}

export function reuseKeyring(ring: Parameters<typeof bindKeyring>[1], options: DataOptions) {
  return bindKeyring(options, ring);
}

export async function firstRevision(data: DataCrypto, id: string, title: string, body: string) {
  return data.createRecord({ id }, body, { title });
}

export async function saveRevision(data: DataCrypto, id: string, encryptedMetadata: string, body: string) {
  return data.encryptRecord({ id, encryptedMetadata }, body);
}

export function rename(data: DataCrypto, file: FileRef, metadata: string, name: string) {
  return data.updateMetadata(file, metadata, { name });
}

// The host owns staging, retries, cleanup and the final publication decision.
export async function stageFile(data: DataCrypto, ref: FileRef, name: string,
  parts: (size: number) => AsyncIterable<Uint8Array>,
  stage: (index: number, ciphertext: Uint8Array) => Promise<void>) {
  const opened = await data.beginFile(ref, { name });
  if (!opened.ok) return opened;
  const writer = opened.value;
  try {
    // The source supplies one empty part for a zero-byte file.
    for await (const bytes of parts(writer.partSize)) {
      const part = await writer.encryptNext(bytes);
      if (!part.ok) return part;
      await stage(part.value.index, part.value.ciphertext);
    }
    return await writer.finish();
  } finally { writer.close(); }
}

export async function readPart(data: DataCrypto, ref: FileRef, metadata: string,
  index: number, bytes: Uint8Array): Promise<Result<Uint8Array>> {
  const opened = await data.openFile(ref, metadata);
  if (!opened.ok) return opened;
  try { return await opened.value.decryptPart(index, bytes); }
  finally { opened.value.close(); }
}
