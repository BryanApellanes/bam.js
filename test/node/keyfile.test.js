// Node only: the key file.
import { test } from 'node:test';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, normalize } from 'node:path';
import { fingerprintOf, utf8, verify } from '../../src/index.js';
import { openFileActorKeyStore } from '../../src/node.js';
import { assert } from '../support/harness.js';

const unix = process.platform !== 'win32';

async function place(t) {
  const directory = await mkdtemp(join(tmpdir(), 'bam-js-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { directory, path: join(directory, 'keys', 'actor.pem') };
}

test('key file: creates a key and reads the same key back', async (t) => {
  const { path } = await place(t);
  const first = await openFileActorKeyStore(path);
  const second = await openFileActorKeyStore(path);
  assert.equal(await first.fingerprint(), await second.fingerprint());
  const signature = await first.sign(utf8('hello'));
  assert.equal(await verify(second.publicKey(), utf8('hello'), signature), true);
  assert.equal(await verify(second.publicKey(), utf8('hello!'), signature), false);
  assert.equal(await readdir(join(path, '..')), ['actor.pem']);
  assert.ok((await readFile(path, 'utf8')).startsWith('-----BEGIN PRIVATE KEY-----\n'));
  assert.ok(first.publicKeyPem().startsWith('-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE'));
  assert.equal(await fingerprintOf(first.publicKeyPem()), await first.fingerprint());
});

test('key file: two openings at once end with one key', async (t) => {
  const { path } = await place(t);
  const stores = await Promise.all([1, 2, 3, 4, 5, 6].map(() => openFileActorKeyStore(path)));
  const fingerprints = new Set(await Promise.all(stores.map((store) => store.fingerprint())));
  assert.equal(fingerprints.size, 1);
  assert.equal(await readdir(join(path, '..')), ['actor.pem']);
});

test('key file: a leading tilde is the home directory', async (t) => {
  const { directory } = await place(t);
  const previous = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  process.env.HOME = process.env.USERPROFILE = directory;
  let store;
  try {
    store = await openFileActorKeyStore('~/keys/home.pem');
  } finally {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
  assert.equal(normalize(store.path), normalize(join(directory, 'keys', 'home.pem')));
  await stat(store.path);
});

test('key file: a file that is not an unencrypted EC key is refused', async (t) => {
  const { path } = await place(t);
  await mkdir(join(path, '..'), { recursive: true });
  const contents = ['not a key', '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n',
    '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n'];
  for (const content of contents) {
    await writeFile(path, content, { mode: 0o600 });
    const error = await assert.rejects(openFileActorKeyStore(path), content);
    assert.ok(/does not hold an unencrypted EC private key/.test(error.message), error.message);
  }
});

test('key file: it is owner-only on Unix, and one others can reach is refused', { skip: !unix && 'file modes are a Unix concept' }, async (t) => {
  const { path } = await place(t);
  const previous = process.umask(0);
  try {
    await openFileActorKeyStore(path);
  } finally {
    process.umask(previous);
  }
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.equal((await stat(join(path, '..'))).mode & 0o077, 0);
  await chmod(path, 0o644);
  const error = await assert.rejects(openFileActorKeyStore(path));
  assert.equal(error.code, 'EACCES');
  await chmod(path, 0o600);
  await openFileActorKeyStore(path);
});
