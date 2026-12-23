import assert from 'node:assert/strict';
import { test } from 'node:test';

globalThis.window = globalThis;
const { createDataCrypto } = await import('@techsologic/data-crypto');
const ok = result => { assert.ok(result.ok, result.reason); return result.value; };

async function readers(t) {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const options = { domain: 'Example', spaceId: 4, factor: async () => Buffer.alloc(32, 7).toString('base64') };
  const source = { name: 'collection:4', key };
  const exact = ok(await createDataCrypto(options, source));
  const compatible = ok(await createDataCrypto({ ...options, consumeTextBOM: true }, source));
  t.after(exact.close);
  t.after(compatible.close);
  return { exact, compatible };
}

test('text and record ciphertext preserves U+FEFF even when written by a BOM-consuming service', async t => {
  const { exact, compatible } = await readers(t);
  const id = 'item';
  const context = { type: 'note', id };
  const metadata = { type: 'archiveMetadata', archiveID: id, spaceID: '4', archiveType: 'Records' };
  const ref = { id, encryptedMetadata: ok(await compatible.encryptString('{}', metadata)) };
  for (const [input, consumed] of [
    ['\uFEFFAlpha', 'Alpha'],
    ['\uFEFF', ''],
    ['\uFEFF\uFEFFA', '\uFEFFA'],
    ['\0\uFEFFA', '\0\uFEFFA'],
    ['🔑', '🔑'],
  ]) {
    const text = ok(await compatible.encryptString(input, context));
    const revision = ok(await compatible.encryptRecord(ref, input));
    ref.encryptedMetadata = revision.encryptedMetadata;
    for (const [reader, expected] of [[exact, input], [compatible, consumed]]) {
      assert.equal(ok(await reader.decryptString(text, context)), expected);
      assert.equal(ok(await reader.decryptRecord(ref, revision.ciphertext)), expected);
    }
  }
  for (const invalid of ['\uD800', '\uDE00', 'A\uD800B']) {
    const failure = { ok: false, reason: 'invalid-data' };
    assert.deepEqual(await compatible.encryptString(invalid, context), failure);
    assert.deepEqual(await compatible.encryptRecord(ref, invalid), failure);
  }
});

test('text BOM handling leaves binary objects and complete file parts byte-exact', async t => {
  const { exact, compatible } = await readers(t);
  for (const prefix of ['efbbbf0001ff', 'efbb', 'fffe0041', '000102ff']) {
    const expected = Buffer.from(prefix, 'hex');
    const input = Buffer.concat([Buffer.of(9), expected, Buffer.of(8)]).subarray(1, -1);
    const binary = ok(await exact.encryptBinary('item', input));
    assert.deepEqual(Buffer.from(ok(await compatible.decryptBinary('item', binary))), expected);
    for (const type of ['Cloud', 'Local']) {
      const ref = { id: 'item', type, size: input.length };
      const writer = ok(await exact.beginFile(ref));
      const part = ok(await writer.encryptNext(input));
      const { encryptedMetadata } = ok(await writer.finish());
      const reader = ok(await compatible.openFile(ref, encryptedMetadata));
      try {
        const frame = Buffer.concat([Buffer.alloc(21, 3), part.ciphertext]);
        const decoded = ok(await reader.decryptPart(0, frame.subarray(21)));
        assert.deepEqual(Buffer.from(decoded), expected);
        assert.deepEqual(frame.subarray(21), Buffer.from(part.ciphertext));
      } finally { reader.close(); }
    }
    assert.deepEqual(input, expected);
  }
});
