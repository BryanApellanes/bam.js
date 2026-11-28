// A key store for the browser: the actor's key in IndexedDB, as a key the page can use but cannot read.
import { MemoryActorKeyStore } from './keys.js';

const STORE = 'keys';

function request(operation) {
  return new Promise((resolve, reject) => {
    operation.onsuccess = () => resolve(operation.result);
    operation.onerror = () => reject(operation.error);
  });
}

function openDatabase(name) {
  const opening = indexedDB.open(name, 1);
  opening.onupgradeneeded = () => opening.result.createObjectStore(STORE);
  return request(opening);
}

/**
 * Opens the actor's key in IndexedDB, making a new one on first use. The result is a key store.
 *
 * The private key is generated as non-extractable: script on the page can sign with it, and nothing can
 * read it out, including this library. It stays until the site's storage is cleared. It belongs to the
 * page's origin, so any script running on that origin can sign with it.
 *
 * database and id name where it is kept; two pages using the same names share one key.
 */
export async function openIndexedDbActorKeyStore({ database = 'bam.js', id = 'actor' } = {}) {
  const db = await openDatabase(database);
  try {
    let pair = await request(db.transaction(STORE, 'readonly').objectStore(STORE).get(id));
    if (!pair) {
      const made = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
      try {
        // add refuses to replace a key another tab stored meanwhile; then that tab's key is the one.
        await request(db.transaction(STORE, 'readwrite').objectStore(STORE).add(made, id));
        pair = made;
      } catch (error) {
        if (error?.name !== 'ConstraintError') throw error;
        pair = await request(db.transaction(STORE, 'readonly').objectStore(STORE).get(id));
      }
    }
    return await MemoryActorKeyStore.fromKeyPair(pair);
  } finally {
    db.close();
  }
}

/** Removes the key, so the next open makes a new one. The actor then has to be registered again. */
export async function deleteIndexedDbActorKey({ database = 'bam.js', id = 'actor' } = {}) {
  const db = await openDatabase(database);
  try {
    await request(db.transaction(STORE, 'readwrite').objectStore(STORE).delete(id));
  } finally {
    db.close();
  }
}
