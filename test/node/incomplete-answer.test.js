// Node only: a real loopback server whose answer to /invoke ends before it is complete.
import { test } from 'node:test';
import { createServer } from 'node:http';
import { ActorClient, BamError, FetchTransport, IncompleteAnswerError, MemoryActorKeyStore } from '../../src/index.js';
import { assert } from '../support/harness.js';

const PLACE_ORDER = 'Contoso.Orders+PlaceOrder, Contoso';
const WIRE = { 'Content-Type': 'application/json', 'Bam-Wire-Format': 'bam-wire/1' };

/** A server that answers each request as mode says, and counts the requests it got. */
async function cutShort(t, mode) {
  const server = createServer((request, response) => {
    server.requests += 1;
    request.resume();
    request.on('end', () => {
      const status = mode.endsWith('refused') ? 400 : 200;
      if (mode.startsWith('length')) response.writeHead(status, { ...WIRE, 'Content-Length': '500' });
      else response.writeHead(status, WIRE);
      response.write('{"trunc');
      // A stalled answer is left open; the others are dropped partway through the body.
      if (mode !== 'stall') setTimeout(() => response.socket.destroy(), 20);
    });
  });
  server.requests = 0;
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const actor = new ActorClient(origin, 'ada', await MemoryActorKeyStore.create(),
    { serverTokens: false, audience: origin, transport: new FetchTransport(origin, { timeoutMs: 300 }) });
  return { server, actor };
}

for (const mode of ['length', 'chunked', 'stall']) {
  test(`socket: a 200 whose body is ${mode === 'stall' ? 'stalled' : `cut off (${mode})`} may have run, and is not tried again`, async (t) => {
    const { server, actor } = await cutShort(t, mode);
    const error = await assert.rejects(actor.invoke(PLACE_ORDER, { sku: 'A-1' }, { format: 'bam-wire/1' }));
    assert.ok(error instanceof BamError, String(error));
    assert.equal([error.status, error.mayHaveRun], [200, true]);
    assert.ok(error.detail.includes('may have run'), error.detail);
    assert.ok(error.cause instanceof IncompleteAnswerError, String(error.cause));
    assert.equal(error.cause.status, 200);
    if (mode === 'stall') assert.equal(error.cause.cause?.name, 'TimeoutError');
    assert.equal(server.requests, 1, 'sent once');
  });
}

test('socket: a refusal whose body is cut off keeps its status, without mayHaveRun', async (t) => {
  const { server, actor } = await cutShort(t, 'length-refused');
  const error = await assert.rejects(actor.invoke(PLACE_ORDER, { sku: 'A-1' }, { format: 'bam-wire/1' }));
  assert.ok(error instanceof BamError, String(error));
  assert.equal([error.status, error.mayHaveRun, error.cause instanceof IncompleteAnswerError], [400, false, true]);
  assert.equal(server.requests, 1);
});

test('socket: the transport reports a body cut off after its status with that status', async (t) => {
  const { server } = await cutShort(t, 'chunked');
  const origin = `http://127.0.0.1:${server.address().port}`;
  const error = await assert.rejects(new FetchTransport(origin).send('GET', '/a', {}, new Uint8Array(0)));
  assert.ok(error instanceof IncompleteAnswerError, String(error));
  assert.equal(error.status, 200);
  assert.ok(error.cause !== undefined);
});
