import type { DataCrypto, DataOptions, FileReader, FileWriter, FileRef, NewRecordRef, RecordRef } from '@techsologic/data-crypto';
import { bindKeyring } from '@techsologic/data-crypto/aws';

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

declare const options: DataOptions;
declare const ring: Parameters<typeof bindKeyring>[1];
declare const existing: RecordRef;
declare const fresh: NewRecordRef;
declare const signal: AbortSignal;

bindKeyring(options, ring);
data.createRecord({ id: 'entry', signal }, 'body', { title: 'A' });
data.readMetadata(ref, 'sealed');
data.updateMetadata({ id: 'note', type: 'Records' }, 'sealed', { title: 'B' });
data.openFile({ ...ref, signal }, 'sealed');
// @ts-expect-error A new record has no stored metadata.
data.createRecord(existing, 'body');
// @ts-expect-error Saving an existing record requires its sealed metadata.
data.encryptRecord(fresh, 'body');
// @ts-expect-error A metadata operation requires an object type.
data.readMetadata({ id: 'note' }, 'sealed');
// @ts-expect-error Messages have a different owner.
data.updateMetadata({ id: 'one', type: 'Msg' }, 'sealed', {});
// @ts-expect-error Cancellation is a host signal.
data.beginFile({ ...ref, signal: true });
