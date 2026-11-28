// Browser only: the IndexedDB key store, and the client over the browser's own fetch against the stand-in
// host that serves this page.
import { ActorClient, BamError, fingerprintOf, utf8, verify } from '../../src/index.js';
import { deleteIndexedDbActorKey, openIndexedDbActorKeyStore } from '../../src/browser.js';
import { assert, test } from '../support/harness.js';

const GREET = 'Sample.Greeter+Greet, Sample';
const text = (bytes) => new TextDecoder().decode(bytes);
const unique = () => 'bam.js-test-' + crypto.randomUUID();

test('browser: the IndexedDB key is made once, kept, and cannot be exported', async () => {
  const database = unique();
  const first = await openIndexedDbActorKeyStore({ database });
  const second = await openIndexedDbActorKeyStore({ database });
  assert.equal(await first.fingerprint(), await second.fingerprint());
  const signature = await first.sign(utf8('hello'));
  assert.equal(await verify(second.publicKey(), utf8('hello'), signature), true);
  assert.equal(await verify(second.publicKey(), utf8('hello!'), signature), false);
  const stored = await new Promise((resolve, reject) => {
    const opening = indexedDB.open(database, 1);
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const reading = opening.result.transaction('keys', 'readonly').objectStore('keys').get('actor');
      reading.onerror = () => reject(reading.error);
      reading.onsuccess = () => {
        opening.result.close();
        resolve(reading.result);
      };
    };
  });
  assert.equal(stored.privateKey.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('pkcs8', stored.privateKey));
  await assert.rejects(crypto.subtle.exportKey('jwk', stored.privateKey));
});

test('browser: openings at once end with one key, ids are separate, and delete makes a new key', async () => {
  const database = unique();
  const stores = await Promise.all([1, 2, 3, 4].map(() => openIndexedDbActorKeyStore({ database })));
  assert.equal(new Set(await Promise.all(stores.map((store) => store.fingerprint()))).size, 1);
  const other = await openIndexedDbActorKeyStore({ database, id: 'other' });
  assert.notEqual(await other.fingerprint(), await stores[0].fingerprint());
  await deleteIndexedDbActorKey({ database });
  const replaced = await openIndexedDbActorKeyStore({ database });
  assert.notEqual(await replaced.fingerprint(), await stores[0].fingerprint());
  assert.equal(await fingerprintOf(replaced.publicKeyPem()), await replaced.fingerprint());
});

test('browser: registers, gets a token and makes signed calls with fetch', async () => {
  // The page is served by the stand-in host, which admits everyone and reads the real clock.
  const handle = 'browser-' + crypto.randomUUID();
  const keys = await openIndexedDbActorKeyStore({ database: unique() });
  const client = new ActorClient(location.origin, handle, keys, { audience: 'https://standin.test' });
  assert.equal(await client.register(), handle);
  assert.equal(await client.invoke(GREET, { name: 'Ada' }), { Greeting: `Hello, Ada, from ${handle}` });
  for (const target of ['/a%20b/caf%C3%A9?x=%2F&y=a+b', '/a//b', '/a?b=1?c=2', '/a%2F..%2Fb', "/a'b(c)*d!e~f?g=[h]&i={j}|k"]) {
    const response = await client.send('PUT', target, { body: 'payload' });
    assert.equal(response.status, 200, `${target}: ${text(response.body)}`);
    assert.equal(JSON.parse(text(response.body)).target, target);
  }
  await assert.rejects(client.send('GET', '/a/../b'));
  const missing = await assert.rejects(client.invoke('Sample.Greeter+Nothing, Sample'));
  assert.equal([missing instanceof BamError, missing.status, missing.detail], [true, 461, 'The operation is not available.']);
  const stranger = new ActorClient(location.origin, handle, keys, { audience: 'https://elsewhere.test' });
  assert.equal((await assert.rejects(stranger.token())).status, 401);
});
