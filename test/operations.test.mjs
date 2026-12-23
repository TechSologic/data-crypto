import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setImmediate as nextTurn } from 'node:timers/promises';

globalThis.window = globalThis;
const { createDataCrypto } = await import('@techsologic/data-crypto');
const ok = result => { assert.ok(result.ok, result.reason); return result.value; };
const failed = (result, reason) => assert.deepEqual(result, { ok: false, reason });
const factor = async () => Buffer.alloc(32, 9).toString('base64');
const file = { id: 'photo', type: 'Cloud', size: 3 };
const note = { id: 'note', type: 'Records' };
const bytes = Uint8Array.of(42, 10, 0);

async function service(t, overrides = {}) {
  const data = ok(await createDataCrypto({ domain: 'Example', spaceId: 8, factor, ...overrides },
    { name: 'collection:8', key: new Uint8Array(32).fill(5) }));
  t.after(data.close);
  return data;
}

async function writeFile(data, ref = file) {
  const writer = ok(await data.beginFile(ref, { name: 'a.png', flags: { shared: true } }));
  try {
    const { ciphertext } = ok(await writer.encryptNext(bytes));
    return { ciphertext, ...ok(await writer.finish()) };
  } finally { writer.close(); }
}

test('create and revise a record without building storage contexts in application code', async t => {
  const requests = [];
  const data = await service(t, { factor: async request => { requests.push(request); return factor(); } });
  const fields = { title: 'text', labels: ['one'] };
  const pending = data.createRecord({ id: note.id, pinRevision: 'r1' }, 'first', fields);
  fields.labels.push('two');
  const first = ok(await pending);
  assert.deepEqual(ok(await data.readMetadata(note, first.encryptedMetadata)), { title: 'text', labels: ['one'] });
  assert.equal(requests.length, 1);
  const { nonce, ...scope } = requests[0];
  assert.deepEqual(scope, { id: note.id, spaceId: 8, type: 'Records', pinRevision: 'r1' });
  assert.equal(Buffer.from(nonce, 'base64').length, 32);
  const ref = { id: note.id, encryptedMetadata: first.encryptedMetadata };
  failed(await data.createRecord(ref, 'replacement'), 'invalid-data');
  const second = ok(await data.encryptRecord(ref, 'second'));
  assert.equal(second.encryptedMetadata, first.encryptedMetadata);
  assert.equal(ok(await data.decryptRecord(ref, first.ciphertext)), 'first');
  assert.equal(ok(await data.decryptRecord(ref, second.ciphertext)), 'second');
  const renamed = ok(await data.updateMetadata(note, ref.encryptedMetadata, { title: 'edited' }));
  assert.deepEqual(ok(await data.readMetadata(note, renamed)), { title: 'edited', labels: ['one'] });
  assert.equal(ok(await data.decryptRecord({ ...ref, encryptedMetadata: renamed }, second.ciphertext)), 'second');
});

for (const type of ['Cloud', 'Local']) {
  test(type + ' rename preserves file storage fields and leaves ciphertext usable', async t => {
    let requests = 0;
    const data = await service(t, { factor: async () => { requests++; return factor(); } });
    const ref = { ...file, type };
    const original = ok(await data.beginFile(ref, { name: 'before', tags: [1, 2] }));
    const { ciphertext } = ok(await original.encryptNext(bytes));
    const { encryptedMetadata } = ok(await original.finish());
    const patch = { name: 'after', info: { a: true } };
    const saving = data.updateMetadata(ref, encryptedMetadata, patch);
    patch.info.a = false;
    const sealed = ok(await saving);
    assert.deepEqual(ok(await data.readMetadata(ref, sealed)), { name: 'after', tags: [1, 2], info: { a: true } });
    assert.deepEqual(ok(await data.readMetadata(ref, encryptedMetadata)), { name: 'before', tags: [1, 2] });
    failed(await data.readMetadata({ ...ref, id: 'elsewhere' }, sealed), 'context-mismatch');
    failed(await data.updateMetadata(note, sealed, {}), 'context-mismatch');
    for (const field of ['kek', 'kekv', 'cloudIntegrity']) {
      failed(await data.updateMetadata(ref, sealed, { [field]: 'value' }), 'invalid-data');
      failed(await data.createRecord({ id: 'new' }, 'value', { [field]: null }), 'invalid-data');
    }
    assert.equal(requests, 1);
    const reader = ok(await data.openFile(ref, sealed));
    t.after(reader.close);
    assert.deepEqual(ok(await reader.decryptPart(0, ciphertext)), bytes);
    assert.equal(requests, 2);
  });
}

for (const operation of ['beginFile', 'openFile', 'createRecord', 'encryptRecord', 'decryptRecord']) {
  test('cancel just one ' + operation + ' while waiting for authorization', async t => {
    const maker = await service(t);
    const sample = await writeFile(maker);
    const first = ok(await maker.createRecord({ id: note.id }, 'entry'));
    const pending = Promise.withResolvers();
    const started = Promise.withResolvers();
    const data = await service(t, { factor: (_request, signal) => {
      started.resolve(signal);
      return pending.promise;
    } });
    const cancellation = new AbortController();
    const ref = { ...file, signal: cancellation.signal };
    const record = { id: note.id, encryptedMetadata: first.encryptedMetadata, signal: cancellation.signal };
    const work = {
      beginFile: () => data.beginFile(ref),
      openFile: () => data.openFile(ref, sample.encryptedMetadata),
      createRecord: () => data.createRecord({ id: note.id, signal: cancellation.signal }, 'entry'),
      encryptRecord: () => data.encryptRecord(record, 'next'),
      decryptRecord: () => data.decryptRecord(record, first.ciphertext),
    };
    const result = work[operation]();
    const provider = await started.promise;
    cancellation.abort();
    const observed = await Promise.race([result, nextTurn('stalled')]);
    pending.resolve(await factor());
    failed(observed, 'closed');
    assert.ok(provider.aborted);
    assert.equal(data.closed.aborted, false);
    failed(await work[operation](), 'closed');
    assert.equal(ok(await data.decryptRecord({ id: note.id, encryptedMetadata: first.encryptedMetadata }, first.ciphertext)), 'entry');
  });
}

test('cancelling a live handle leaves siblings in the same keyring usable', async t => {
  const data = await service(t);
  const sample = await writeFile(data);
  const controller = new AbortController();
  const ref = { ...file, signal: controller.signal };
  const reader = ok(await data.openFile(ref, sample.encryptedMetadata));
  const writer = ok(await data.beginFile(ref));
  const sibling = ok(await data.openFile(file, sample.encryptedMetadata));
  t.after(sibling.close);
  controller.abort();
  failed(await writer.encryptNext(bytes), 'closed');
  failed(await reader.decryptPart(0, sample.ciphertext), 'closed');
  failed(await writer.finish(), 'closed');
  assert.deepEqual(ok(await sibling.decryptPart(0, sample.ciphertext)), bytes);
});

test('text identities and context labels require well-formed Unicode', async t => {
  const bad = '\uD800';
  const data = await service(t);
  for (const context of [{ label: bad }, { [bad]: 'example' }]) {
    failed(await data.encryptString('valid', context), 'invalid-data');
  }
  failed(await data.encryptBinary(bad, bytes), 'invalid-data');
  failed(await data.beginFile({ ...file, id: bad }), 'invalid-data');
  failed(await data.createRecord({ id: bad }, 'valid'), 'invalid-data');
  const options = { domain: 'Example', spaceId: 4 };
  const source = { name: 'collection', key: new Uint8Array(32) };
  failed(await createDataCrypto({ ...options, domain: bad }, source), 'invalid-data');
  failed(await createDataCrypto(options, { ...source, name: bad }), 'invalid-data');
});

test('metadata from an unmarked object requires an explicit read setting', async t => {
  const data = await service(t);
  const plain = { name: 'note' };
  const unmarked = ok(await data.encryptString(JSON.stringify(plain)));
  failed(await data.readMetadata(note, unmarked), 'context-mismatch');
  const allow = { allowUnmarked: true };
  assert.deepEqual(ok(await data.readMetadata(note, unmarked, allow)), plain);
  const updated = ok(await data.updateMetadata(note, unmarked, { name: 'new' }, allow));
  assert.deepEqual(ok(await data.readMetadata(note, updated)), { name: 'new' });
  failed(await data.readMetadata(file, updated, allow), 'context-mismatch');
});

test('closing the service cancels operations that have their own active signal', async t => {
  const scope = new AbortController();
  const child = new AbortController();
  const data = await service(t, { signal: scope.signal });
  const sample = await writeFile(data);
  const ref = { ...file, signal: child.signal };
  const reader = ok(await data.openFile(ref, sample.encryptedMetadata));
  const writer = ok(await data.beginFile(ref));
  scope.abort();
  assert.equal(child.signal.aborted, false);
  failed(await reader.decryptPart(0, sample.ciphertext), 'closed');
  failed(await writer.encryptNext(bytes), 'closed');
});

test('provider failure returns a result and a later operation can retry', async t => {
  let count = 0;
  const data = await service(t, { factor() {
    if (++count === 1) throw Error('provider failed');
    return factor();
  } });
  failed(await data.createRecord({ id: note.id }, 'one'), 'unavailable');
  const saved = ok(await data.createRecord({ id: note.id }, 'two'));
  assert.equal(ok(await data.decryptRecord({ id: note.id, encryptedMetadata: saved.encryptedMetadata },
    saved.ciphertext)), 'two');
});
