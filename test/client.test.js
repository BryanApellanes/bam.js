// The whole flow against the stand-in host, and each part of the client on its own.
import {
  ActorClient, BamError, FetchTransport, MemoryActorKeyStore, ProofSigner, Response, clientToken, decodeToken, utf8,
  verifyToken,
} from '../src/index.js';
import { Clock, RecordingTransport, assert, test } from './support/harness.js';
import { StandInHost, judgeProof } from './support/standin.js';

const GREET = 'Sample.Greeter+Greet, Sample';
const ORIGIN = 'https://api.example.test';
const text = (bytes) => new TextDecoder().decode(bytes);
const lowered = (headers) => Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]));

async function flow() {
  const clock = new Clock();
  const host = new StandInHost({ clock: clock.read });
  const keys = await MemoryActorKeyStore.create();
  const options = { audience: host.audience, clock: clock.read, transport: host.transport() };
  return { clock, host, keys, options, client: new ActorClient(ORIGIN, 'ada', keys, options) };
}

test('flow: registers, is admitted and invokes', async () => {
  const { client, host } = await flow();
  assert.equal(await client.register(), 'ada');
  host.admit('ada');
  assert.equal(await client.invoke(GREET, { name: 'Ada' }), { Greeting: 'Hello, Ada, from ada' });
});

test('flow: is refused until admitted', async () => {
  const { client } = await flow();
  await client.register();
  const refused = await assert.rejects(client.invoke(GREET, { name: 'Ada' }));
  assert.ok(refused instanceof BamError);
  assert.equal([refused.status, refused.detail], [401, 'Authentication failed.']);
});

test('flow: registering a taken handle is refused', async () => {
  const { client, options } = await flow();
  await client.register();
  const second = new ActorClient(ORIGIN, 'ada', await MemoryActorKeyStore.create(), options);
  const refused = await assert.rejects(second.register());
  assert.equal([refused.status, refused.detail], [400, 'Registration was not accepted.']);
});

test('flow: a wrong audience is refused', async () => {
  const { client, host, keys, options } = await flow();
  await client.register();
  host.admit('ada');
  const stranger = new ActorClient(ORIGIN, 'ada', keys, { ...options, audience: 'https://elsewhere.test' });
  assert.equal((await assert.rejects(stranger.token())).status, 401);
});

test('flow: signs the target exactly as it is given', async () => {
  const { client, host } = await flow();
  await client.register();
  host.admit('ada');
  for (const target of ['/a%20b/caf%C3%A9?x=%2F&y=a+b', '/a/../b//c', '/a?', '/a?b=1?c=2']) {
    const response = await client.send('PUT', target, { body: 'payload' });
    assert.equal(response.status, 200, target);
    assert.equal(JSON.parse(text(response.body)).target, target);
    assert.equal(host.requestLines.at(-1), `PUT ${target} HTTP/1.1`);
  }
});

test('flow: reuses one token and renews it before it expires', async () => {
  const { client, host, clock } = await flow();
  await client.register();
  host.admit('ada');
  await client.invoke(GREET, { name: 'Ada' });
  await client.invoke(GREET, { name: 'Ada' });
  assert.equal(host.tokensIssued, 1);
  clock.now += host.tokenSeconds - 30;
  await client.invoke(GREET, { name: 'Ada' });
  assert.equal(host.tokensIssued, 2);
});

test('flow: a 401 is tried once more with a new token', async () => {
  const { client, host } = await flow();
  await client.register();
  host.admit('ada');
  await client.invoke(GREET, { name: 'Ada' });
  await host.replaceServerKey();
  assert.equal(await client.invoke(GREET, { name: 'Ada' }), { Greeting: 'Hello, Ada, from ada' });
  assert.equal(host.tokensIssued, 2);
});

test('flow: every request carries a new nonce', async () => {
  const { client, host } = await flow();
  await client.register();
  host.admit('ada');
  for (let i = 0; i < 5; i++) assert.equal((await client.send('GET', '/things')).status, 200);
  assert.equal(host.nonces.get('ada').size, 5);
});

test('flow: requests sent at once share one token', async () => {
  const { client, host } = await flow();
  await client.register();
  host.admit('ada');
  const answers = await Promise.all([1, 2, 3, 4].map(() => client.send('GET', '/things')));
  assert.equal(answers.map((reply) => reply.status), [200, 200, 200, 200]);
  assert.equal(host.tokensIssued, 1);
});

test('flow: reports the status, reason and retry-after', async () => {
  const { client, host } = await flow();
  await client.register();
  host.admit('ada');
  host.refuseNextWith = 503;
  const refused = await assert.rejects(client.invoke(GREET, { name: 'Ada' }));
  assert.equal([refused.status, refused.detail, refused.retryAfter], [503, 'retry later', 30]);
  const missing = await assert.rejects(client.invoke('Sample.Greeter+Nothing, Sample'));
  assert.equal([missing.status, missing.detail], [461, 'The operation is not available.']);
});

test('flow: a clock outside the window is refused', async () => {
  const { client, host, keys, options, clock } = await flow();
  await client.register();
  host.admit('ada');
  assert.equal((await client.send('GET', '/things')).status, 200);
  const slow = new ActorClient(ORIGIN, 'ada', keys, { ...options, proofClock: () => clock.now - 301 });
  assert.equal((await slow.send('GET', '/things')).status, 401);
  const fast = new ActorClient(ORIGIN, 'ada', keys, { ...options, proofClock: () => clock.now + 301 });
  assert.equal((await fast.send('GET', '/things')).status, 401);
  const near = new ActorClient(ORIGIN, 'ada', keys, { ...options, proofClock: () => clock.now - 299 });
  assert.equal((await near.send('GET', '/things')).status, 200);
});

test('parts: a proof signs the request it names', async () => {
  const keys = await MemoryActorKeyStore.create();
  const signer = new ProofSigner(keys, { clock: () => 1790000000, nonceSource: () => 'fixed-nonce-0001' });
  const headers = await signer.sign('post', '/a?b=1', utf8('{}'));
  assert.equal(headers['X-Bam-Timestamp'], '1790000000');
  assert.equal(headers['X-Bam-Proof-Nonce'], 'fixed-nonce-0001');
  assert.equal(headers['X-Bam-Body-Signature-Algorithm'], 'SHA256WITHECDSA');
  const sent = lowered(headers);
  const judge = (target, body) => judgeProof('POST', target, utf8(body), sent, keys.publicKey(), 1790000000, new Set());
  assert.equal(await judge('/a?b=1', '{}'), true);
  assert.equal(await judge('/a?b=2', '{}'), false);
  assert.equal(await judge('/a?b=1', '{ }'), false);
});

test('parts: two proofs of one request differ', async () => {
  const signer = new ProofSigner(await MemoryActorKeyStore.create());
  const first = await signer.sign('GET', '/a');
  const second = await signer.sign('GET', '/a');
  assert.notEqual(first['X-Bam-Proof-Nonce'], second['X-Bam-Proof-Nonce']);
  assert.ok(/^[0-9a-f]{32}$/.test(first['X-Bam-Proof-Nonce']));
});

test('parts: a proof refuses a target it cannot cover', async () => {
  const signer = new ProofSigner(await MemoryActorKeyStore.create());
  for (const target of ['http://host/a', 'a', '/a#top', '/a\nb', '']) {
    await assert.rejects(signer.sign('GET', target), JSON.stringify(target));
  }
  await assert.rejects(signer.sign('', '/a'));
  await assert.rejects(signer.sign('GE\nT', '/a'));
});

test('parts: a client token carries the claims the host checks', async () => {
  const keys = await MemoryActorKeyStore.create();
  const token = await clientToken(keys, 'ada', { audience: ORIGIN, now: 1790000000.9 });
  const claims = decodeToken(token);
  assert.equal([claims.sub, claims.iss, claims.aud], ['ada', 'client', ORIGIN]);
  assert.equal([claims.iat, claims.exp], [1790000000, 1790000120]);
  assert.ok(/^[0-9a-f]{32}$/.test(claims.sid));
  assert.ok(await verifyToken(token, keys.publicKey()));
  assert.equal('aud' in decodeToken(await clientToken(keys, 'ada')), false);
});

test('parts: client-signed mode never asks for a server token', async () => {
  const keys = await MemoryActorKeyStore.create();
  const transport = new RecordingTransport([new Response(200, {}, utf8('{}'))]);
  const client = new ActorClient(ORIGIN, 'ada', keys, { audience: 'aud', transport, serverTokens: false });
  await client.send('GET', '/things');
  assert.equal(transport.sent.length, 1);
  const bearer = transport.sent[0].headers.Authorization.slice(7);
  assert.ok(await verifyToken(bearer, keys.publicKey()));
  assert.equal(decodeToken(bearer).aud, 'aud');
});

test('parts: reads response names without regard to case', async () => {
  const keys = await MemoryActorKeyStore.create();
  const token = await clientToken(keys, 'ada', { now: 1790000000 });
  const transport = new RecordingTransport([new Response(200, {}, utf8(JSON.stringify({ Token: token }))),
    new Response(200, {}, utf8('{}'))]);
  const client = new ActorClient(ORIGIN, 'ada', keys, { transport, clock: () => 1789999000 });
  await client.send('GET', '/things', { proof: false });
  assert.equal(transport.sent[1].headers.Authorization, 'Bearer ' + token);
  assert.equal('X-Bam-Body-Signature' in transport.sent[1].headers, false);
});

test('parts: an answer without a token is an error', async () => {
  const transport = new RecordingTransport([new Response(200, {}, utf8('{}'))]);
  const client = new ActorClient(ORIGIN, 'ada', await MemoryActorKeyStore.create(), { transport });
  assert.ok((await assert.rejects(client.token())) instanceof BamError);
});

test('parts: a refusal without a JSON body is still reported', async () => {
  const answers = [new Response(401, {}, utf8('Authentication failed.')), new Response(400), new Response(415)];
  const client = new ActorClient(ORIGIN, 'ada', await MemoryActorKeyStore.create(), { transport: new RecordingTransport(answers) });
  const plain = await assert.rejects(client.token());
  assert.equal([plain.status, plain.detail], [401, 'Authentication failed.']);
  const empty = await assert.rejects(client.register());
  assert.equal([empty.status, empty.detail], [400, 'The host gave no reason.']);
  assert.equal((await assert.rejects(client.register())).status, 415);
});

test('parts: the origin must be an origin', () => {
  for (const origin of ['api.example.test', 'ftp://api.example.test', 'https://api.example.test/base',
    'https://api.example.test/?a=1', 'https://api.example.test/#top', 'https://user:pass@api.example.test', '']) {
    assert.throws(() => new FetchTransport(origin), origin);
  }
  new FetchTransport('https://api.example.test/');
  new FetchTransport('https://api.example.test');
});

test('parts: plain http is for loopback only', () => {
  for (const origin of ['http://127.0.0.1:8080', 'http://localhost', 'http://[::1]:5000', ORIGIN]) new FetchTransport(origin);
  for (const origin of ['http://api.example.test', 'http://10.0.0.5:8080', 'http://localhost.example.test',
    'http://127.0.0.1.example.test']) {
    assert.throws(() => new FetchTransport(origin), origin);
  }
  new FetchTransport('http://10.0.0.5:8080', { allowPlainHttp: true });
});

test('parts: a target fetch would rewrite is refused before anything is sent', async () => {
  let calls = 0;
  const transport = new FetchTransport(ORIGIN, { fetch: async () => {
    calls += 1;
    return new globalThis.Response('{}', { status: 200 });
  } });
  for (const target of ['/a/../b', '/a/./b', '/a?', '/a b', '/café', '/a#top', 'a',
    '/\\other.example.test/a', 'https://other.example.test/a', '/a\tb']) {
    await assert.rejects(transport.send('GET', target, {}, new Uint8Array(0)), JSON.stringify(target));
  }
  assert.equal(calls, 0);
  for (const target of ['/', '/a%20b/caf%C3%A9?x=%2F&y=a+b', '/a//b', '/a?b=1?c=2', '/a%2F..%2Fb']) {
    assert.equal((await transport.send('GET', target, {}, new Uint8Array(0))).status, 200, target);
  }
  assert.equal(calls, 5);
  // A target that starts with two slashes is a path on this host, and goes to this host.
  let last = null;
  const watching = new FetchTransport(ORIGIN, { fetch: async (url) => {
    last = url;
    return new globalThis.Response('{}', { status: 200 });
  } });
  await watching.send('GET', '//other.example.test/a', {}, new Uint8Array(0));
  assert.equal(last, ORIGIN + '//other.example.test/a');
});

test('parts: the transport asks fetch for no redirects, no cookies and no cache', async () => {
  let seen = null;
  const transport = new FetchTransport(ORIGIN, { fetch: async (url, options) => {
    seen = { url, options };
    return new globalThis.Response('hi', { status: 201, headers: { 'X-Thing': 'v' } });
  } });
  const reply = await transport.send('POST', '/a?b=1', { 'Content-Type': 'text/plain' }, utf8('x'));
  assert.equal([seen.url, seen.options.method, seen.options.redirect, seen.options.credentials, seen.options.cache],
    [ORIGIN + '/a?b=1', 'POST', 'error', 'omit', 'no-store']);
  assert.equal(seen.options.body, utf8('x'));
  assert.equal([reply.status, reply.header('x-thing'), text(reply.body)], [201, 'v', 'hi']);
  await transport.send('GET', '/a', {}, new Uint8Array(0));
  assert.equal(seen.options.body, undefined);
});
