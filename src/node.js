// A key store for Node: the actor's key in a file that only its owner can read.
import { constants } from 'node:fs';
import { link, mkdir, open, readFile, stat, unlink } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { b64Decode, b64Encode } from './encoding.js';
import { MemoryActorKeyStore } from './keys.js';

const BEGIN = '-----BEGIN PRIVATE KEY-----';
const END = '-----END PRIVATE KEY-----';

function expand(path) {
  if (path === '~') return homedir();
  if (path.startsWith('~/') || path.startsWith('~\\')) return join(homedir(), path.slice(2));
  return path;
}

async function exists(path) {
  try {
    await stat(path);
    return true;
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
}

async function create(path) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const pem = BEGIN + '\n' + b64Encode(pkcs8).match(/.{1,64}/g).join('\n') + '\n' + END + '\n';
  pkcs8.fill(0);
  const directory = dirname(path);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  // The file is made for its owner only, under a name nothing else has. The key is complete before it
  // gets its real name, and linking refuses to replace a key that appeared meanwhile, so two processes
  // starting at once end up reading the same key.
  const temporary = join(directory, '.key-' + crypto.randomUUID() + '.tmp');
  const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    await handle.writeFile(pem);
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await link(temporary, path);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  } finally {
    await unlink(temporary);
  }
}

/**
 * Opens the key kept in a PEM file, making the file and a new key on first use. The result is a key
 * store: publicKey(), publicKeyPem(), fingerprint(), sign(bytes), and path.
 *
 * A leading ~ in the path is the user's home directory.
 *
 * On Unix the file is created with mode 0600 and never exists with wider access, a directory made for it
 * is 0700, and an existing key file that its group or others can reach is refused. On Windows it inherits
 * the access rules of its directory, so keep it in the user's profile.
 *
 * The file is unencrypted PKCS#8. WebCrypto cannot write a password-protected key file, so protect the
 * file with the file system, or keep the key somewhere better and pass your own key store.
 */
export async function openFileActorKeyStore(path) {
  const full = resolve(expand(String(path)));
  if (!(await exists(full))) await create(full);
  if (process.platform !== 'win32' && ((await stat(full)).mode & 0o077) !== 0) {
    const error = new Error(`${full} can be reached by its group or others. Run: chmod 600 ${full}`);
    error.code = 'EACCES';
    throw error;
  }
  const lines = (await readFile(full, 'utf8')).trim().split(/\r?\n/).map((line) => line.trim());
  let pkcs8;
  try {
    if (lines[0] !== BEGIN || lines.at(-1) !== END) throw new Error('not PEM');
    pkcs8 = b64Decode(lines.slice(1, -1).join(''));
  } catch {
    throw new Error(`${full} does not hold an unencrypted EC private key.`);
  }
  let store;
  try {
    store = await MemoryActorKeyStore.fromPkcs8(pkcs8);
  } catch {
    throw new Error(`${full} does not hold an unencrypted EC private key.`);
  } finally {
    pkcs8.fill(0);
  }
  return {
    path: full,
    publicKey: () => store.publicKey(),
    publicKeyPem: () => store.publicKeyPem(),
    fingerprint: () => store.fingerprint(),
    sign: (data) => store.sign(data),
  };
}
