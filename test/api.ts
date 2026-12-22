import type { DataCrypto, FileReader, FileWriter, FileRef } from '@techsologic/data-crypto';
declare const data: DataCrypto;
declare const reader: FileReader;
declare const writer: FileWriter;
declare const part: Uint8Array;
declare const ref: FileRef;

// @ts-expect-error A reserved file needs a plaintext size.
data.beginFile({ type: 'Cloud', id: 'example' });
// @ts-expect-error Text cannot supply a file part.
writer.encryptNext('file');
// @ts-expect-error The caller cannot override the write index.
writer.encryptNext(1, part);
// @ts-expect-error Every read requires the original index.
reader.decryptPart(part);
// @ts-expect-error Readers cannot encrypt.
reader.encryptNext(part);
// @ts-expect-error A writer has no storage authority.
writer.commit();
// @ts-expect-error A record revision uses a separate interface.
data.beginFile({ ...ref, type: 'Records' });
// @ts-expect-error File metadata must be sealed.
data.openFile(ref, { kek: 'untrusted' });
// @ts-expect-error Contexts consist of strings.
data.encryptString('text', { scope: 9 });
async function checkResults() {
  const opened = await data.openFile(ref, 'sealed');
  // @ts-expect-error Expected failures do not yield a handle.
  opened.value.decryptPart(0, part);
  const end = await writer.finish();
  if (!end.ok) return;
  // @ts-expect-error No plaintext seed is exposed in the manifest.
  end.value.seed;
  // @ts-expect-error Completed part lengths are immutable.
  end.value.partSizes.push(4);
}
