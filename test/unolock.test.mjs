import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

globalThis.window = globalThis;
const { createDataCrypto } = await import('@techsologic/data-crypto');
// Fixed outputs from older UnoLock writers. See fixtures/README.md for provenance.
const samples = JSON.parse(readFileSync(new URL('./fixtures/unolock.json', import.meta.url), 'utf8'));
const expectedBytes = Uint8Array.from({ length: 37 }, (_, i) => i);
const ok = result => { assert.equal(result.ok, true, result.reason); return result.value; };

async function open(t, { spaceId, id, type, factor }) {
  const requests = [];
  const data = ok(await createDataCrypto({
    domain: 'UnoLock', spaceId, consumeTextBOM: true,
    factor: factor && (async request => {
      requests.push(request);
      return factor.value;
    }),
  }, {
    name: spaceId ? 'sharedSpaceKey:' + spaceId : 'clientDataKey',
    key: Uint8Array.from({ length: 32 }, (_, i) => spaceId + i),
  }));
  t.after(() => {
    data.close();
    assert.deepEqual(requests, factor ? [{ id, spaceId, type, nonce: factor.nonce }] : []);
  });
  return data;
}

test('read UnoLock 2.0.5 text and binary with the original key names', async t => {
  const personal = await open(t, { spaceId: 0 });
  const shared = await open(t, { spaceId: 9 });
  const note = 'Résumé 🔑';
  const context = { type: 'note', id: 'example', spaceID: '9' };
  assert.equal(ok(await personal.decryptString(samples.strings.unmarked)), note);
  assert.equal(ok(await shared.decryptString(samples.strings.typed, context)), note);
  assert.deepEqual(ok(await shared.decryptBinary('example', Buffer.from(samples.binary, 'base64'))), expectedBytes);
  assert.equal(ok(await personal.decryptString(samples.strings.bom)), note);
});

for (const sample of samples.files) {
  const { worker, id, type, size, index, encryptedMetadata, ciphertext, unmarked } = sample;
  test('read ' + type + ' part ' + index + ' from UnoLock worker ' + worker, async t => {
    const data = await open(t, sample);
    const ref = { id, type, size };
    if (unmarked) assert.equal((await data.openFile(ref, encryptedMetadata)).reason, 'context-mismatch');
    const reader = ok(await data.openFile(ref, encryptedMetadata, { allowUnmarked: unmarked }));
    t.after(reader.close);
    const part = Buffer.from(ciphertext, 'base64');
    assert.deepEqual(ok(await reader.decryptPart(index, part)), expectedBytes);
    assert.equal(part.toString('base64'), ciphertext);
  });
}

for (const sample of samples.records) {
  const { worker, format, id, encryptedMetadata, ciphertext, unmarked, expected } = sample;
  test('read UnoLock Records from ' + worker + ' (' + format + ')', async t => {
    const data = await open(t, { ...sample, type: 'Records' });
    const ref = { id, encryptedMetadata };
    if (unmarked) assert.equal((await data.decryptRecord(ref, ciphertext)).reason, 'context-mismatch');
    const result = await data.decryptRecord(ref, ciphertext, { allowUnmarked: unmarked });
    assert.equal(ok(result), expected);
  });
}
