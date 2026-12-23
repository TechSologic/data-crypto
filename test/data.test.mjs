import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.window = globalThis;
const { createDataCrypto } = await import('@techsologic/data-crypto');
const { bindKeyring } = await import('@techsologic/data-crypto/aws');
const { RawAesKeyringWebCrypto: Ring, RawAesWrappingSuiteIdentifier, buildClient, CommitmentPolicy }
  = await import('@aws-crypto/client-browser');
const ok = result => { assert.equal(result.ok, true, result.reason); return result.value; };
const bytes = n => new Uint8Array(n).fill(27);
const options = { domain: 'Example', spaceId: 4, factor: async () => Buffer.from(bytes(32)).toString('base64') };
const file = { id: 'item', type: 'Cloud', size: 3 };
const source = () => ({ name: 'collection:4', key: bytes(32) });
async function service(t, config = {}) {
  const data = ok(await createDataCrypto({ ...options, ...config }, source()));
  t.after(data.close);
  return data;
}

test('typed strings preserve Unicode and the object binding', async t => {
  const data = await service(t);
  const context = { object: 'one', type: 'note' };
  const sealed = ok(await data.encryptString('Hello \u{1f512}', context));
  assert.equal(ok(await data.decryptString(sealed, context)), 'Hello \u{1f512}');
  for (const other of [undefined, { ...context, object: 'two' }]) {
    assert.equal((await data.decryptString(sealed, other, { allowUnmarked: true })).reason, 'context-mismatch');
  }
  const plain = ok(await data.encryptString('example'));
  assert.equal((await data.decryptString(plain, context)).reason, 'context-mismatch');
  assert.equal(ok(await data.decryptString(plain, context, { allowUnmarked: true })), 'example');
});

test('unmarked metadata rejects conflicting authenticated object fields', async t => {
  const data = await service(t);
  const key = source();
  const suite = RawAesWrappingSuiteIdentifier.AES256_GCM_IV12_TAG16_NO_PADDING;
  const masterKey = await Ring.importCryptoKey(key.key, suite);
  const ring = new Ring({ keyName: key.name, keyNamespace: 'aes-namespace',
    wrappingSuite: suite, masterKey, utf8Sorting: true });
  const metadata = { name: 'other object' };
  const { result } = await buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT).encrypt(
    ring, new TextEncoder().encode(JSON.stringify(metadata)), {
      encryptionContext: { safeID: options.domain, type: 'archiveMetadata', archiveID: 'other',
        spaceID: String(options.spaceId), archiveType: 'Cloud' },
    });
  const sealed = Buffer.from(result).toString('base64');
  const read = { allowUnmarked: true };
  assert.deepEqual(await data.readMetadata({ id: 'item', type: 'Cloud' }, sealed, read),
    { ok: false, reason: 'context-mismatch' });
  assert.deepEqual(ok(await data.readMetadata({ id: 'other', type: 'Cloud' }, sealed, read)), metadata);
});

test('text preserves leading U+FEFF, including a one-character string', async t => {
  const data = await service(t);
  for (const text of ['\uFEFF', '\uFEFFHello \u{1F512}']) {
    assert.equal(ok(await data.decryptString(ok(await data.encryptString(text)))), text);
  }
});

test('text rejects unpaired surrogates before encoding', async t => {
  const data = await service(t);
  for (const text of ['\uD800', 'a\uDC00b']) {
    assert.deepEqual(await data.encryptString(text), { ok: false, reason: 'invalid-data' });
  }
});

test('binary object IDs and non-extractable key handles', async t => {
  const material = source();
  const previous = material.key.slice();
  const data = ok(await createDataCrypto(options, material));
  t.after(data.close);
  const key = await crypto.subtle.importKey('raw', material.key, 'AES-GCM', false, ['encrypt','decrypt']);
  const native = ok(await createDataCrypto(options, { name: material.name, key }));
  t.after(native.close);
  const sealed = ok(await data.encryptBinary('one', bytes(9)));
  assert.deepEqual(ok(await native.decryptBinary('one', sealed)), bytes(9));
  assert.equal((await native.decryptBinary('two', sealed)).reason, 'context-mismatch');
  assert.deepEqual(material.key, previous);
  assert.equal((await bindKeyring(options, {})).ok, false);
});

test('one part at a time, exact length, no early or repeated finalization', async t => {
  const data = await service(t);
  const writer = ok(await data.beginFile(file));
  assert.equal((await writer.finish()).reason, 'invalid-state');
  assert.equal((await writer.encryptNext(bytes(2))).reason, 'invalid-data');
  const operation = writer.encryptNext(bytes(3));
  assert.equal((await writer.encryptNext(bytes(3))).reason, 'invalid-state');
  const part = ok(await operation);
  assert.equal(part.index, 0);
  assert.equal((await writer.encryptNext(bytes(3))).reason, 'invalid-state');
  assert.deepEqual(ok(await writer.finish()).partSizes, [part.ciphertext.length]);
  assert.equal((await writer.finish()).reason, 'closed');
});

for (const type of ['Cloud', 'Local']) for (const bindFileParts of [true, false]) {
  test(type + ' multipart read in reverse order, binding ' + bindFileParts, async t => {
    const data = await service(t, { bindFileParts });
    const ref = { ...file, type, size: 10 * 1024 * 1024 + 1 };
    const writer = ok(await data.beginFile(ref, { name: 'report' }));
    const first = bytes(writer.partSize);
    const last = Uint8Array.of(93);
    const a = ok(await writer.encryptNext(first));
    const b = ok(await writer.encryptNext(last));
    assert.deepEqual([a.index, b.index], [0, 1]);
    const { encryptedMetadata, partSizes } = ok(await writer.finish());
    assert.deepEqual(partSizes, [a.ciphertext.length,b.ciphertext.length]);
    assert.equal((await data.openFile({ ...ref, id: 'other' }, encryptedMetadata)).reason, 'context-mismatch');
    const reader = ok(await data.openFile(ref, encryptedMetadata));
    const cached = b.ciphertext.slice();
    assert.deepEqual(ok(await reader.decryptPart(1, b.ciphertext)), last);
    assert.deepEqual(b.ciphertext, cached);
    assert.deepEqual(ok(await reader.decryptPart(0, a.ciphertext)), first);
    reader.close();
    assert.equal((await reader.decryptPart(1, b.ciphertext)).reason, 'closed');
  });
}

test('empty files retain one complete part', async t => {
  const data = await service(t);
  const ref = { ...file, size: 0 };
  const writer = ok(await data.beginFile(ref));
  const part = ok(await writer.encryptNext(bytes(0)));
  const meta = ok(await writer.finish());
  const reader = ok(await data.openFile(ref, meta.encryptedMetadata));
  assert.equal(ok(await reader.decryptPart(0, part.ciphertext)).length, 0);
});

test('a detached buffer does not prevent retrying the same file part', async t => {
  const data = await service(t);
  const writer = ok(await data.beginFile({ ...file, size: 0 }));
  const detached = bytes(0);
  structuredClone(detached, { transfer: [detached.buffer] });
  assert.equal((await writer.encryptNext(detached)).reason, 'invalid-data');
  const part = ok(await writer.encryptNext(bytes(0)));
  assert.equal(part.index, 0);
  assert.deepEqual(ok(await writer.finish()).partSizes, [part.ciphertext.length]);
});

test('revocation closes files and invalidates outstanding provider work', async t => {
  const lifetime = new AbortController();
  const data = await service(t, { signal: lifetime.signal });
  const writer = ok(await data.beginFile(file));
  lifetime.abort();
  assert.equal((await writer.encryptNext(bytes(3))).reason, 'closed');
  assert.equal((await data.encryptString('text')).reason, 'closed');
  const start = Promise.withResolvers();
  const finish = Promise.withResolvers();
  const pending = await service(t, { factor: (request, signal) => {
    start.resolve(signal); return finish.promise;
  } });
  const opening = pending.beginFile(file);
  const signal = await start.promise;
  pending.close();
  assert.equal(signal.aborted, true);
  finish.resolve(await options.factor());
  assert.equal((await opening).reason, 'closed');
});

test('file factors receive a scoped request and fresh seed commitment only', async t => {
  const requests = [];
  const data = await service(t, { factor: request => { requests.push(request); return options.factor(); } });
  for (let i = 0; i < 2; i++) ok(await data.beginFile({ ...file, pinRevision: 'r' })).close();
  const { nonce, ...fields } = requests[0];
  assert.deepEqual(fields, { type: 'Cloud', id: file.id, spaceId: 4, pinRevision: 'r' });
  assert.notEqual(nonce, requests[1].nonce);
  assert.equal((await data.beginFile(file, { kekv: 4 })).reason, 'invalid-data');
  assert.equal((await (await service(t, { factor: undefined })).beginFile(file)).reason, 'unavailable');
});

test('record revisions reuse sealed metadata and request a fresh factor', async t => {
  const data = await service(t);
  const id = 'notes';
  const context = { type: 'archiveMetadata', archiveID: id, spaceID: '4', archiveType: 'Records' };
  const first = ok(await data.encryptRecord({ id, encryptedMetadata: ok(await data.encryptString('{}', context)) }, 'one'));
  const ref = { id, encryptedMetadata: first.encryptedMetadata };
  const second = ok(await data.encryptRecord(ref, 'two'));
  assert.equal(second.encryptedMetadata, first.encryptedMetadata);
  assert.notEqual(first.ciphertext.slice(4, 48), second.ciphertext.slice(4, 48));
  assert.equal(ok(await data.decryptRecord(ref, first.ciphertext)), 'one');
  assert.equal(ok(await data.decryptRecord(ref, second.ciphertext)), 'two');
});

test('saving an unmarked record upgrades its metadata once and preserves the seed', async t => {
  const data = await service(t);
  const id = 'notes';
  const context = { type: 'archiveMetadata', archiveID: id, spaceID: '4', archiveType: 'Records' };
  const metadata = { kekv: 2, kek: Buffer.from(bytes(48)).toString('base64'),
    attributes: { externalId: '9007199254740993', tags: ['one', 'two'] } };
  const json = JSON.stringify(metadata, null, 2);
  const legacy = { id, encryptedMetadata: ok(await data.encryptString(json)) };
  const body = ok(await data.encryptString('original'));
  const compatible = { allowUnmarked: true };
  assert.equal((await data.decryptRecord(legacy, body)).reason, 'context-mismatch');
  const original = ok(await data.decryptRecord(legacy, body, compatible));
  assert.equal(original, 'original');
  const saved = ok(await data.encryptRecord(legacy, original + ' edited', compatible));
  const ref = { id, encryptedMetadata: saved.encryptedMetadata };
  assert.equal(ok(await data.decryptRecord(ref, saved.ciphertext)), 'original edited');
  assert.equal(ok(await data.decryptString(ref.encryptedMetadata, context)), json);
  assert.equal(ok(await data.encryptRecord(ref, 'next', compatible)).encryptedMetadata, ref.encryptedMetadata);
  assert.equal((await data.encryptRecord({ ...ref, id: 'other' }, 'next', compatible)).reason, 'context-mismatch');
});

test('legacy JSON metadata still accepts an initial byte order mark', async t => {
  const data = await service(t);
  const encryptedMetadata = ok(await data.encryptString('\uFEFF{}'));
  const reader = ok(await data.openFile(file, encryptedMetadata, { allowUnmarked: true }));
  reader.close();
});

test('new file metadata is a JSON object captured before authorization', async t => {
  let calls = 0;
  const data = await service(t, { factor: () => { calls++; return options.factor(); } });
  for (const invalid of [new Date(), { name: 2n }, { cloudIntegrity: {} }, { kek: 'seed' }]) {
    assert.equal((await data.beginFile(file, invalid)).reason, 'invalid-data');
  }
  assert.equal(calls, 0);
  const metadata = { attributes: { name: 'original' } };
  const pending = data.beginFile(file, metadata);
  metadata.attributes.name = 'edited';
  const writer = ok(await pending);
  ok(await writer.encryptNext(bytes(3)));
  const { encryptedMetadata } = ok(await writer.finish());
  const context = { type: 'archiveMetadata', archiveID: file.id, spaceID: '4', archiveType: file.type };
  assert.equal(JSON.parse(ok(await data.decryptString(encryptedMetadata, context))).attributes.name, 'original');
});
