// Node only: the reader's default monotonic clock is performance.now (bam.protocol#283). It stubs performance.now with
// node:test's mock, which the browser page doesn't load.
import { mock, test } from 'node:test';
import { KeyHistoryReader } from '../../src/index.js';
import { assert } from '../support/harness.js';
import { ACCOUNT, MINUTE, clock, devLevel, documentAt, json, routed, status } from '../support/repository.js';

test('key history reader: measures on performance.now when no monotonic clock is given (bam.protocol#283)', async () => {
  const time = clock();
  let forward = 5000.25;
  const stub = mock.method(performance, 'now', () => forward);
  try {
    let up = true;
    const repository = routed(() => (up ? json(documentAt(9)) : status(503)));
    const source = new KeyHistoryReader({ level: devLevel(), options: { maximumStaleFor: 24 * 60 * MINUTE }, fetch: repository.fetch, clock: time.read });
    await source.lookup(ACCOUNT, 9);
    up = false;
    // The wall clock was set back two days and has since caught up to ten minutes past the fetch; 48h10m really passed.
    time.now += 10 * MINUTE;
    forward += 48 * 60 * MINUTE + 10 * MINUTE;
    const caughtUp = await source.lookup(ACCOUNT, 9);
    assert.equal(caughtUp.kind, 'unavailable', JSON.stringify(caughtUp));
    assert.ok(caughtUp.message.includes(`${(48 * 60 + 10) * MINUTE} ms ago`), caughtUp.message);
  } finally {
    stub.mock.restore();
  }
});

test('key history reader: reports a whole number of milliseconds when the clocks read fractions', async () => {
  const time = clock();
  let forward = 1000.4;
  const stub = mock.method(performance, 'now', () => forward);
  try {
    let up = true;
    const repository = routed(() => (up ? json(documentAt(9)) : status(503)));
    const source = new KeyHistoryReader({ level: devLevel(), options: { maximumStaleFor: 60 * MINUTE }, fetch: repository.fetch, clock: time.read });
    await source.lookup(ACCOUNT, 9);
    up = false;
    forward += 61 * MINUTE + 0.35;
    const stale = await source.lookup(ACCOUNT, 9);
    assert.equal(stale.kind, 'unavailable', JSON.stringify(stale));
    assert.ok(stale.message.includes(`${61 * MINUTE} ms ago`), stale.message);
  } finally {
    stub.mock.restore();
  }
});
