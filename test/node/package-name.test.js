// Node only: the package is published as bam-protocol (bam.js#40), and every entry in its export map resolves by
// that name. A package with an export map can import itself by name, so this fails if the name or a subpath drifts.
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { assert } from '../support/harness.js';
import * as local from '../../src/index.js';

test('package: the npm name is bam-protocol, and the repository keeps its name (bam.js#40)', async () => {
  const manifest = JSON.parse(await readFile(new URL('../../package.json', import.meta.url), 'utf8'));
  assert.equal(manifest.name, 'bam-protocol');
  assert.equal(manifest.repository, 'github:BryanApellanes/bam.js');
});

test('package: bam-protocol, bam-protocol/node and bam-protocol/browser import by name (bam.js#40)', async () => {
  const root = await import('bam-protocol');
  const node = await import('bam-protocol/node');
  const browser = await import('bam-protocol/browser');
  assert.equal(root.ActorClient, local.ActorClient, 'the root export is src/index.js');
  assert.equal(typeof node.openFileActorKeyStore, 'function');
  assert.equal(typeof browser.openIndexedDbActorKeyStore, 'function');
});
