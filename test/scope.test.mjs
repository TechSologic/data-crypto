import assert from 'node:assert/strict';
import { test } from 'node:test';

globalThis.window = globalThis;
const { createDataCrypto } = await import('@techsologic/data-crypto');
const { bindKeyring } = await import('@techsologic/data-crypto/aws');
const { RawAesKeyringWebCrypto: Ring, RawAesWrappingSuiteIdentifier, buildClient, CommitmentPolicy }
  = await import('@aws-crypto/client-browser');
const sdk = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
const wrappingSuite = RawAesWrappingSuiteIdentifier.AES256_GCM_IV12_TAG16_NO_PADDING;
const options = { domain: 'Example', spaceId: 4 };
const source = { name: 'collection:4', key: new Uint8Array(32).fill(17) };
const ok = r => { assert.ok(r.ok, r.reason); return r.value; };
const invalid = r => assert.deepEqual(r, { ok: false, reason: 'invalid-data' });

async function ring(utf8Sorting, keyName = source.name) {
  const masterKey = await Ring.importCryptoKey(source.key.slice(), wrappingSuite);
  return new Ring({ keyNamespace: 'aes-namespace', keyName, wrappingSuite, masterKey, utf8Sorting });
}

test('factory and explicit UTF-8 rings exchange custom contexts regardless of locale', async t => {
  const factory = ok(await createDataCrypto(options, source));
  const ordered = ok(await bindKeyring(options, await ring(true)));
  t.after(factory.close);
  t.after(ordered.close);
  // Uppercase Y sorts before lowercase a in UTF-8. Czech also orders ch after d.
  const context = { type: 'note', Year: '2026', chapter: '1', date: 'today' };
  for (const [writer, reader] of [[factory, ordered], [ordered, factory]]) {
    const stored = ok(await writer.encryptString('sample', context));
    assert.equal(ok(await reader.decryptString(stored, context)), 'sample');
  }
});

test('the caller can retain legacy ordering for previously stored custom contexts', async t => {
  const context = { type: 'note', Year: '2026' };
  const { result } = await sdk.encrypt(await ring(false), new TextEncoder().encode('sample'), {
    encryptionContext: { ...context, safeID: options.domain, unolockObjectVersion: '1' },
  });
  const reader = ok(await bindKeyring(options, await ring(false)));
  t.after(reader.close);
  assert.equal(ok(await reader.decryptString(Buffer.from(result).toString('base64'), context)), 'sample');
});

for (const entry of ['factory', 'existing ring']) {
  test(entry + ' snapshots class options, including the provider receiver and scope signal', async t => {
    const lifetime = new AbortController();
    let reads = 0;
    class Options {
      domain = 'Example';
      spaceId = 4;
      get signal() { reads++; return lifetime.signal; }
      get consumeTextBOM() { return true; }
      get bindFileParts() { return false; }
      #factor = Buffer.alloc(32, 7).toString('base64');
      async factor() { return this.#factor; }
    }
    const config = new Options();
    const opening = entry === 'factory' ? createDataCrypto(config, source) : bindKeyring(config, await ring(true));
    config.spaceId = 7;
    config.domain = 'Changed';
    const data = ok(await opening);
    t.after(data.close);
    assert.equal(reads, 1);
    assert.equal(ok(await data.decryptString(ok(await data.encryptString('\uFEFFbody')))), 'body');
    const ref = { id: 'one', type: 'Local', size: 0 };
    const writer = ok(await data.beginFile(ref));
    ok(await writer.encryptNext(new Uint8Array()));
    const saved = ok(await writer.finish());
    const other = ok(await createDataCrypto(options, source));
    t.after(other.close);
    const raw = ok(await other.decryptString(saved.encryptedMetadata,
      { type: 'archiveMetadata', archiveID: 'one', archiveType: 'Local', spaceID: '4' }));
    assert.equal(JSON.parse(raw).cloudIntegrity, undefined);
    lifetime.abort();
    assert.equal(data.closed.aborted, true);
    assert.deepEqual(await data.encryptString('after'), { ok: false, reason: 'closed' });
  });
}

test('leading BOM in header fields fails before writing or requesting a factor', async t => {
  let calls = 0;
  const data = ok(await createDataCrypto({ ...options, factor: async () => {
    calls++;
    return Buffer.alloc(32, 7).toString('base64');
  } }, source));
  t.after(data.close);
  const id = '\uFEFFone';
  invalid(await data.encryptString('message', { id }));
  invalid(await data.encryptString('message', { [id]: 'one' }));
  invalid(await data.encryptBinary(id, Uint8Array.of(1)));
  invalid(await data.createRecord({ id }, 'message'));
  invalid(await data.beginFile({ id, type: 'Cloud', size: 1 }));
  assert.equal(calls, 0);
  const context = { id: 'a\uFEFFb' };
  const saved = ok(await data.encryptString('\uFEFFmessage', context));
  assert.equal(ok(await data.decryptString(saved, context)), '\uFEFFmessage');
});

test('a leading BOM in a domain or key name prevents new writes while retaining Node reads', async t => {
  for (const [domain, name] of [['\uFEFFExample', source.name], [options.domain, '\uFEFFkey']]) {
    const existing = await ring(true, name);
    const { result } = await sdk.encrypt(existing, new TextEncoder().encode('previous'),
      { encryptionContext: { safeID: domain } });
    for (const opened of [await createDataCrypto({ ...options, domain }, { ...source, name }),
      await bindKeyring({ ...options, domain }, existing)]) {
      const data = ok(opened);
      t.after(data.close);
      assert.equal(ok(await data.decryptString(Buffer.from(result).toString('base64'))), 'previous');
      invalid(await data.encryptString('next'));
    }
  }
});
