// Node only: the client over a real socket, with fetch, against the stand-in host.
import { test } from 'node:test';
import { createServer } from 'node:http';
import { ActorClient, BamError, FetchTransport, MemoryActorKeyStore } from '../../src/index.js';
import { Clock, assert } from '../support/harness.js';
import { serve } from '../support/serve.js';
import { StandInHost } from '../support/standin.js';

const GREET = 'Sample.Greeter+Greet, Sample';
const text = (bytes) => new TextDecoder().decode(bytes);

async function flow(t) {
  const clock = new Clock();
  const host = new StandInHost({ clock: clock.read });
  const server = await serve(host);
  t.after(() => server.close());
  const keys = await MemoryActorKeyStore.create();
  const client = new ActorClient(server.origin, 'ada', keys, { audience: host.audience, clock: clock.read });
  return { clock, host, client, origin: server.origin };
}

test('socket: registers, is admitted and invokes over fetch', async (t) => {
  const { client, host } = await flow(t);
  assert.equal(await client.register(), 'ada');
  const refused = await assert.rejects(client.invoke(GREET, { name: 'Ada' }));
  assert.equal([refused instanceof BamError, refused.status, refused.detail], [true, 401, 'Authentication failed.']);
  host.admit('ada');
  assert.equal(await client.invoke(GREET, { name: 'Ada' }), { Greeting: 'Hello, Ada, from ada' });
});

test('socket: the target reaches the wire exactly as it was signed', async (t) => {
  const { client, host } = await flow(t);
  await client.register();
  host.admit('ada');
  for (const target of ['/a%20b/caf%C3%A9?x=%2F&y=a+b', '/a//b', '/a?b=1?c=2', '/a%2F..%2Fb', '/', '//double/start',
    "/a'b(c)*d!e~f?g=[h]&i={j}|k"]) {
    const response = await client.send('PUT', target, { body: 'payload' });
    assert.equal(response.status, 200, `${target}: ${text(response.body)}`);
    assert.equal(JSON.parse(text(response.body)).target, target);
    assert.equal(host.requestLines.at(-1), `PUT ${target} HTTP/1.1`);
  }
});

test('socket: a target fetch would change is refused and nothing is sent', async (t) => {
  const { client, host } = await flow(t);
  await client.register();
  host.admit('ada');
  await client.token();
  const before = host.requestLines.length;
  for (const target of ['/a/../b', '/a?', '/a b', '/café']) {
    const error = await assert.rejects(client.send('GET', target), target);
    assert.ok(/would not send the target/.test(error.message), error.message);
  }
  assert.equal(host.requestLines.length, before);
});

test('socket: GET, a body, response headers and the retry on a replaced server key', async (t) => {
  const { client, host } = await flow(t);
  await client.register();
  host.admit('ada');
  assert.equal(JSON.parse(text((await client.send('GET', '/things?x=1')).body)), { method: 'GET', target: '/things?x=1', bytes: 0, hex: '' });
  const posted = await client.send('POST', '/things', { body: new Uint8Array(70000).fill(7) });
  assert.equal(JSON.parse(text(posted.body)).bytes, 70000);
  assert.equal(posted.header('Content-Type'), 'application/json');
  host.refuseNextWith = 503;
  const refused = await assert.rejects(client.invoke(GREET, { name: 'Ada' }));
  assert.equal([refused.status, refused.detail, refused.retryAfter], [503, 'retry later', 30]);
  await host.replaceServerKey();
  assert.equal(await client.invoke(GREET, { name: 'Ada' }), { Greeting: 'Hello, Ada, from ada' });
  assert.equal(host.tokensIssued, 2);
});

test('socket: a redirect is not followed, and a slow host times out', async (t) => {
  const seen = [];
  const server = createServer((request, response) => {
    seen.push(request.url);
    if (request.url === '/slow') return;
    response.writeHead(307, { Location: '/elsewhere' }).end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  await assert.rejects(new FetchTransport(origin).send('GET', '/start', { Authorization: 'Bearer secret' }, new Uint8Array(0)));
  assert.equal(seen, ['/start']);
  const started = Date.now();
  await assert.rejects(new FetchTransport(origin, { timeoutMs: 200 }).send('GET', '/slow', {}, new Uint8Array(0)));
  assert.ok(Date.now() - started < 5000);
});
