// Node only: the README's key history demo still runs and prints the vector account's key lines.
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { assert } from '../support/harness.js';

const run = promisify(execFile);
const demo = fileURLToPath(new URL('../../examples/key-history-demo.mjs', import.meta.url));

test('key history demo: looks the vector account up from a loopback stand-in and prints six key lines', async () => {
  const { stdout } = await run(process.execPath, [demo, '9'], { timeout: 30000 });
  const lines = stdout.trim().split('\n');
  assert.equal(lines[0].includes('head seq 9'), true);
  assert.equal(lines.length, 7);
  assert.equal(lines.filter((line) => line.includes('current')).length, 2);
  assert.equal(lines.filter((line) => line.includes('(compromised)')).length, 4);
});
