import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setImmediate as nextTurn } from 'node:timers/promises';

globalThis.window = globalThis;
const { createDataCrypto } = await import('@techsologic/data-crypto');
const key = () => ({ name: 'collection:4', key: new Uint8Array(32).fill(19) });
const value = result => { assert.equal(result.ok, true, result.reason); return result.value; };
const file = { id: 'sample', type: 'Cloud', size: 1 };

for (const operation of ['file', 'record']) {
  test(operation + ' releases its caller on close before a pending factor settles', async t => {
    const started = Promise.withResolvers();
    const pending = Promise.withResolvers();
    const lifetime = new AbortController();
    const data = value(await createDataCrypto({
      domain: 'Example', spaceId: 4, signal: lifetime.signal,
      factor(_request, signal) {
        started.resolve(signal);
        return pending.promise;
      },
    }, key()));
    t.after(data.close);
    const metadata = value(await data.encryptString('{}',
      { type: 'archiveMetadata', archiveID: 'notes', archiveType: 'Records', spaceID: '4' }));
    const writing = operation === 'file' ? data.beginFile(file)
      : data.encryptRecord({ id: 'notes', encryptedMetadata: metadata }, 'text');
    const signal = await started.promise;
    if (operation === 'file') lifetime.abort();
    else data.close();
    assert.ok(signal.aborted);
    const result = await Promise.race([writing, nextTurn('still waiting for provider')]);
    // A late settlement must neither revive the scope nor cause an unhandled rejection.
    if (operation === 'file') pending.reject(new Error('provider ended after close'));
    else pending.resolve(Buffer.alloc(32, 2).toString('base64'));
    assert.deepEqual(result, { ok: false, reason: 'closed' });
    assert.equal(await writing, result);
  });
}
