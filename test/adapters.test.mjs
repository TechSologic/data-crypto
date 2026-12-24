import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash, createHmac, hkdfSync, verify } from 'node:crypto';

globalThis.window = globalThis;
const { CacheAuthenticator } = await import('@techsologic/data-crypto');
const { createKeyring, KeyringScopes, bindKeyring, rewriteLegacyHeader, rewriteLegacyString } =
  await import('@techsologic/data-crypto/aws');
const { receiveAttachmentKey, encryptAttachmentPart, decryptAttachmentPart, exportAttachmentKey, attachmentEncryptionHandle } =
  await import('@techsologic/data-crypto/attachments');
const { requestProof, pointerProof, contentDigest, createSigningKeys } = await import('@techsologic/data-crypto/proofs');
const ok = r => { assert.ok(r.ok, r.reason); return r.value; };
const bytes = n => Uint8Array.from({ length: n }, (_, i) => i);
const b64 = value => Buffer.from(value).toString('base64');
const ring = () => createKeyring({ key: bytes(32), name: 'reader' });
const factor = async () => b64(bytes(32));
const file = { id: 'fixture', type: 'Local', size: 9 };

test('fixed storage transforms modify only wrapped-key bytes and reject incomplete inputs before mutation', () => {
  const prefix = [2, 5, 120, ...bytes(32), 0, 0, 0, 1, 0, 1, 65, 0, 1, 66, 0, 4];
  const message = Uint8Array.of(...prefix, 1, 2, 3, 4, 23, 24);
  const original = message.slice();
  const kek = rewriteLegacyHeader(message, b64([4, 3, 2, 1]));
  assert.deepEqual(message, Uint8Array.of(...prefix, 5, 1, 1, 5, 23, 24));
  assert.deepEqual(rewriteLegacyString(b64(message), kek), { data: b64(original), kek });
  for (const input of [message.slice(0, 10), message.slice(0, -3), Uint8Array.of(1, ...message.subarray(1))]) {
    const before = input.slice();
    assert.throws(() => rewriteLegacyHeader(input, kek));
    assert.deepEqual(input, before);
  }
});

test('sealed metadata and host-authenticated fields use the same file bytes in both directions', async t => {
  const scope = ok(await bindKeyring({ domain: 'Example', spaceId: 7, factor }, await ring()));
  t.after(scope.close);
  const context = { type: 'archiveMetadata', archiveID: file.id, spaceID: '7', archiveType: file.type };
  const first = ok(await scope.beginStoredFile(file));
  assert.equal(first.partCount, 1);
  assert.equal(first.fields.kekv, 4);
  const part = ok(await first.encryptNext(bytes(9))).ciphertext;
  const sealed = ok(await scope.encryptString(JSON.stringify(first.fields), context));
  first.close();
  const reader = ok(await scope.openFile(file, sealed));
  assert.deepEqual(ok(await reader.decryptPart(0, part)), bytes(9));
  assert.equal('sealPart' in reader, false);
  const second = ok(await scope.beginFile(file));
  const next = ok(await second.encryptNext(bytes(9))).ciphertext;
  const manifest = ok(await second.finish());
  const fields = JSON.parse(ok(await scope.decryptString(manifest.encryptedMetadata, context)));
  const stored = ok(await scope.openStoredFile(file, fields));
  assert.deepEqual(ok(await stored.decryptPart(0, next)), bytes(9));
  assert.equal((await stored.decryptPart(1, next)).ok, false);
  assert.equal((await scope.openStoredFile({ type: file.type, id: file.id }, fields)).ok, false);
  assert.equal((await scope.beginStoredFile({ type: file.type, id: file.id })).ok, false);
  stored.close();
  assert.deepEqual(await stored.decryptPart(0, next), { ok: false, reason: 'closed' });
});

test('scope replacement cancels authorization and cannot share a request factor', async t => {
  const scopes = new KeyringScopes({ domain: 'Example' });
  t.after(() => scopes.clear());
  const initial = await ring();
  const next = await ring();
  const cached = ok(await scopes.bind(7, initial));
  assert.equal(cached, ok(await scopes.bind(7, initial)));
  const request = Promise.withResolvers();
  const response = Promise.withResolvers();
  const scoped = ok(await scopes.bind(7, initial, async (ref, signal) => {
    request.resolve(signal);
    return response.promise;
  }));
  const write = scoped.beginStoredFile(file);
  const signal = await request.promise;
  const fresh = ok(await scopes.bind(7, next));
  assert.equal(signal.aborted, true);
  assert.equal(cached.closed.aborted, true);
  assert.deepEqual(await write, { ok: false, reason: 'closed' });
  response.resolve(await factor());
  assert.deepEqual(await fresh.beginStoredFile(file), { ok: false, reason: 'unavailable' });
  assert.equal(fresh.closed.aborted, false);
});

test('only an installed space key satisfies a required binding, and replacement retires the old service', async t => {
  const scopes = new KeyringScopes({ domain: 'Example' });
  t.after(() => scopes.clear());
  const fallback = await ring();
  const borrowed = ok(await scopes.forSpace(7, fallback));
  const missing = { ok: false, reason: 'unavailable' };
  assert.deepEqual(await scopes.forSpace(7), missing);
  const source = { key: bytes(32).reverse(), name: 'collection:7' };
  ok(await scopes.install(7, source));
  assert.deepEqual(source.key, bytes(32).reverse());
  assert.equal(borrowed.closed.aborted, true);
  const shared = ok(await scopes.forSpace(7));
  assert.equal(ok(await scopes.forSpace(7, fallback)), shared);
  assert.deepEqual(await scopes.bind(7, fallback), { ok: false, reason: 'invalid-state' });
  const packet = ok(await shared.encryptString('shared data'));
  const peer = ok(await bindKeyring({ domain: 'Example', spaceId: 7 }, await createKeyring(source)));
  t.after(peer.close);
  assert.equal(ok(await peer.decryptString(packet)), 'shared data');
  assert.deepEqual(await scopes.install(7, { ...source, key: bytes(31) }), { ok: false, reason: 'invalid-data' });
  assert.equal(ok(await scopes.forSpace(7)), shared);
  ok(await scopes.install(7, { ...source, key: bytes(32) }));
  assert.equal(shared.closed.aborted, true);
  scopes.remove(7);
  assert.deepEqual(await scopes.forSpace(7), missing);
});

test('pending imports cannot revive removed or replaced space keys', async t => {
  const scopes = new KeyringScopes({ domain: 'Example' });
  t.after(() => scopes.clear());
  const source = { key: bytes(32), name: 'reader' };
  const removed = scopes.install(1, source);
  scopes.remove(1);
  const cleared = scopes.install(2, source);
  scopes.clear();
  const replaced = scopes.install(3, source);
  const newest = scopes.install(3, { ...source, key: bytes(32).reverse() });
  for (const pending of [removed, cleared, replaced]) {
    assert.deepEqual(await pending, { ok: false, reason: 'closed' });
  }
  ok(await newest);
  assert.equal((await scopes.forSpace(1)).ok, false);
  assert.equal((await scopes.forSpace(2)).ok, false);
  const fresh = ok(await scopes.forSpace(3));
  scopes.clear();
  assert.equal(fresh.closed.aborted, true);
});

test('attachment reads require a counter unless the host opts into single-IV compatibility', async () => {
  const raw = bytes(32);
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', true, ['encrypt', 'decrypt']);
  const encrypt = await attachmentEncryptionHandle(key);
  const decrypt = await receiveAttachmentKey(await exportAttachmentKey(key), 'decrypt', false);
  assert.equal(await receiveAttachmentKey(encrypt, 'encrypt', true), encrypt);
  await assert.rejects(receiveAttachmentKey(encrypt, 'decrypt', true));
  await assert.rejects(receiveAttachmentKey(encrypt, 'encrypt', false));
  const iv = bytes(12);
  const descriptor = { v: 2, iv: b64(iv) };
  const packet = ok(await encryptAttachmentPart(encrypt, descriptor, 258, bytes(27)));
  assert.deepEqual(ok(await decryptAttachmentPart(decrypt, descriptor, 258, packet)), bytes(27));
  const expected = Uint8Array.of(...iv.slice(0, 8), 0, 0, 1, 2);
  assert.deepEqual(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: expected }, key, packet)), bytes(27));
  assert.equal((await decryptAttachmentPart(decrypt, descriptor, 1, packet)).ok, false);
  for (const n of [-1, 0x100000000, 0.5]) assert.equal((await encryptAttachmentPart(encrypt, descriptor, n, bytes(2))).ok, false);
  const legacy = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes(9)));
  for (const v of [undefined, 1, 2]) {
    const ref = { ...descriptor, v };
    assert.equal((await decryptAttachmentPart(decrypt, ref, 1, legacy)).ok, false);
    assert.deepEqual(ok(await decryptAttachmentPart(decrypt, ref, 1, legacy, 'allow-single-iv')), bytes(9));
  }
});

test('cache block authentication matches an independent native-format calculation', async () => {
  const raw = bytes(32);
  const root = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
  const cache = await CacheAuthenticator.create(root, 'Example');
  const key = hkdfSync('sha256', raw, 'Example device archive cache v1', 'block authentication and opaque addresses', 32);
  const entry = await cache.address(['part', 'file', 1, 'rev']);
  assert.equal(entry, createHmac('sha256', key).update('["part","file",1,"rev"]').digest('hex'));
  const partKey = createHmac('sha256', key).update(JSON.stringify(['part-mac', entry])).digest();
  const part = await cache.part(entry);
  assert.equal('encoded' in part, false);
  assert.equal((await cache.part(entry, true)).encoded, b64(partKey));
  const digest = createHash('sha256').update(bytes(23)).digest('hex');
  assert.equal(await part.tag(0, 23, bytes(23)), createHmac('sha256', partKey).update('0/23/' + digest).digest('hex'));
});

test('request and pointer signatures preserve their exact JSON ordering and digest encodings', async () => {
  const payload = { z: 'ü', a: { 2: true, 10: false } };
  const { publicKey, privateKeyPkcs8 } = await createSigningKeys();
  for (const [profile, encoding, body] of [
    [requestProof, 'hex', '{"a":{"10":false,"2":true},"z":"ü"}'],
    [pointerProof, 'base64url', '{"a":{"2":true,"10":false},"z":"ü"}'],
  ]) {
    const signature = await profile.sign(privateKeyPkcs8, payload);
    assert.equal(profile.serialize(payload), body);
    assert.equal(await profile.digest(payload), createHash('sha256').update(body).digest(encoding));
    assert.equal(verify(null, Buffer.from(body), { key: Buffer.from(publicKey, 'base64url'), format: 'der', type: 'spki' },
      Buffer.from(signature, 'base64url')), true);
    assert.equal(await profile.verify(publicKey, payload, signature), true);
    assert.equal(await profile.verify(publicKey, { ...payload, z: 'changed' }, signature), false);
  }
  assert.equal(await contentDigest(bytes(25).subarray(1, 4), 'base64'), createHash('sha256').update(bytes(4).slice(1)).digest('base64'));
});

test('storage checksums cover only the selected bytes in order', async () => {
  const { createContentHash, contentMD5, manifestDigest } = await import('@techsologic/data-crypto/checksums');
  const value = new TextEncoder().encode('!abc!').subarray(1, 4);
  assert.deepEqual(contentMD5(value), { md5Hex: '900150983cd24fb0d6963f7d28e17f72', md5base64: 'kAFQmDzST7DWlj99KOF/cg==' });
  const hash = createContentHash();
  hash.update(value.subarray(0, 1));
  hash.update(value.subarray(1));
  const expected = createHash('sha256').update('abc').digest('hex');
  assert.equal(hash.digest(), expected);
  assert.equal(manifestDigest(value), expected);
  assert.throws(() => hash.update(value));
});

test('discarding an incomplete transfer destroys the running checksum', async () => {
  const { createContentHash } = await import('@techsologic/data-crypto/checksums');
  const hash = createContentHash();
  hash.update(bytes(7));
  hash.destroy();
  assert.throws(() => hash.digest());
  assert.throws(() => hash.update(bytes(7)));
});

test('cancelled key preparation stops before importing an attachment handle', async () => {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  await assert.rejects(attachmentEncryptionHandle(key, () => { throw new Error('cancelled'); }), /cancelled/);
});
