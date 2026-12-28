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
  assert.notEqual(decodeToken(await clientToken(keys, 'ada', { now: 1790000000 })).sid, claims.sid);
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
    'http://127.0.0.1.example.test', 'http://xlocalhost', 'http://x127.0.0.1', 'http://1127.0.0.1.test']) {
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

test('parts: a body of any byte type is signed and sent as the same bytes', async () => {
  const { client, host } = await flow();
  await client.register();
  host.admit('ada');
  const five = utf8('hello');
  const padded = new Uint8Array([9, ...five, 9]);
  const bodies = {
    string: 'hello',
    Uint8Array: five,
    subarray: padded.subarray(1, 6),
    ArrayBuffer: five.slice().buffer,
    DataView: new DataView(padded.buffer, 1, 5),
    Uint8ClampedArray: new Uint8ClampedArray(five),
  };
  // A browser page has shared memory only when it is cross-origin isolated; the test page is not.
  if (typeof SharedArrayBuffer !== 'undefined') {
    const shared = new Uint8Array(new SharedArrayBuffer(7));
    shared.set(padded);
    bodies['Uint8Array over shared memory'] = shared.subarray(1, 6);
    bodies['DataView over shared memory'] = new DataView(shared.buffer, 1, 5);
  }
  for (const [kind, body] of Object.entries(bodies)) {
    for (const proof of [true, false]) {
      const reply = await client.send('POST', '/things', { body, proof });
      // Without a proof the stand-in host refuses the request, having read its body all the same.
      assert.equal(reply.status, proof ? 200 : 401, kind);
    }
  }
  // What arrives is compared byte for byte, through a transport that records it.
  const sent = new RecordingTransport(Array.from({ length: 40 }, () => new Response(200, {}, utf8('{}'))));
  const direct = new ActorClient(ORIGIN, 'ada', await MemoryActorKeyStore.create(), { transport: sent, serverTokens: false });
  for (const [kind, body] of Object.entries(bodies)) {
    for (const proof of [true, false]) {
      await direct.send('POST', '/things', { body, proof });
      assert.equal(sent.sent.at(-1).body, five, kind);
      assert.ok(sent.sent.at(-1).body instanceof Uint8Array, kind);
      assert.equal(Object.prototype.toString.call(sent.sent.at(-1).body.buffer), '[object ArrayBuffer]', kind);
    }
  }
  // A Uint16Array is its bytes, not its elements.
  const wide = new Uint16Array([0x6568, 0x6c6c]);
  const echoed = JSON.parse(text((await client.send('POST', '/things', { body: wide })).body));
  assert.equal([echoed.bytes, echoed.hex], [4, '68656c6c']);
  assert.equal(JSON.parse(text((await client.send('POST', '/things', { body: bodies.DataView })).body)).hex, '68656c6c6f');
  const before = host.nonces.get('ada').size;
  for (const body of [5, {}, [104, 105], true, new Blob(['hello'])]) {
    assert.ok((await assert.rejects(client.send('POST', '/things', { body }))) instanceof TypeError, String(body));
    assert.ok((await assert.rejects(client.send('POST', '/things', { body, proof: false }))) instanceof TypeError);
  }
  assert.equal(host.nonces.get('ada').size, before);
  assert.equal((await client.send('GET', '/things', { body: null })).status, 200);
});

test('parts: the transport sends an ArrayBuffer or a view as its bytes and refuses anything else', async () => {
  const seen = [];
  const transport = new FetchTransport(ORIGIN, { fetch: async (url, options) => {
    seen.push(options.body);
    return new globalThis.Response('{}', { status: 200 });
  } });
  const five = utf8('hello');
  for (const body of [five, five.slice().buffer, new DataView(five.slice().buffer), 'hello']) {
    await transport.send('POST', '/a', {}, body);
    assert.equal(seen.pop(), five);
  }
  for (const body of [new ArrayBuffer(0), new Uint8Array(0), '', undefined]) {
    await transport.send('POST', '/a', {}, body);
    assert.equal(seen.pop(), undefined);
  }
  assert.ok((await assert.rejects(transport.send('POST', '/a', {}, { length: 5 }))) instanceof TypeError);
  assert.equal(seen.length, 0);
});

test('flow: requests refused on one token fetch one new token between them', async () => {
  const keys = await MemoryActorKeyStore.create();
  const tokens = [await clientToken(keys, 'ada', { now: 1790000000 }), await clientToken(keys, 'ada', { now: 1790000001 })];
  let tokenRequests = 0;
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  const transport = { async send(method, target, headers) {
    if (target === '/actor/token') {
      tokenRequests += 1;
      return new Response(200, {}, utf8(JSON.stringify({ token: tokens[tokenRequests - 1] })));
    }
    if (headers.Authorization !== 'Bearer ' + tokens[0]) return new Response(200, {}, utf8('{}'));
    // The first token is refused. The refusal of /late arrives after /early has already renewed.
    if (target === '/late') await held;
    return new Response(401);
  } };
  const client = new ActorClient(ORIGIN, 'ada', keys, { transport, clock: () => 1790000000 });
  const late = client.send('GET', '/late');
  assert.equal((await client.send('GET', '/early')).status, 200);
  assert.equal(tokenRequests, 2);
  release();
  assert.equal((await late).status, 200);
  assert.equal(tokenRequests, 2);
});

test('parts: client-signed mode does not try a 401 again', async () => {
  const transport = new RecordingTransport([new Response(401)]);
  const client = new ActorClient(ORIGIN, 'ada', await MemoryActorKeyStore.create(), { transport, serverTokens: false });
  assert.equal((await client.send('GET', '/things')).status, 401);
  assert.equal(transport.sent.length, 1);
});

test('parts: register returns the handle the host gives, or its own when the host gives none', async () => {
  const answers = [new Response(200, {}, utf8('{"KeySetHandle":"ada-1"}')), new Response(200, {}, utf8('{}'))];
  const client = new ActorClient(ORIGIN, 'ada', await MemoryActorKeyStore.create(), { transport: new RecordingTransport(answers) });
  assert.equal(await client.register(), 'ada-1');
  assert.equal(await client.register(), 'ada');
});

test('parts: an origin written with a trailing slash sends to the same place', async () => {
  let last = null;
  const transport = new FetchTransport(ORIGIN + '/', { fetch: async (url) => {
    last = url;
    return new globalThis.Response('{}', { status: 200 });
  } });
  await transport.send('GET', '/a?b=1', {}, new Uint8Array(0));
  assert.equal(last, ORIGIN + '/a?b=1');
});

// An answer whose headers arrive and whose body never ends, from a fetch that ignores its signal.
function endless(record) {
  return {
    status: 200,
    headers: new Headers({ 'Content-Type': 'application/json' }),
    body: { getReader: () => ({
      read: () => new Promise(() => {}),
      cancel: async () => {
        record.cancelled = true;
      },
    }) },
  };
}

test('parts: the timeout covers the body, even when fetch ignores its signal', async () => {
  const record = { cancelled: false };
  let signal = null;
  const transport = new FetchTransport(ORIGIN, { timeoutMs: 50, fetch: async (url, options) => {
    signal = options.signal;
    return endless(record);
  } });
  const started = Date.now();
  const error = await assert.rejects(transport.send('GET', '/a', {}, new Uint8Array(0)));
  // The status arrived, so the timeout is reported with it.
  assert.equal([error.name, error.status, error.cause?.name], ['IncompleteAnswerError', 200, 'TimeoutError']);
  assert.ok(Date.now() - started < 400);
  assert.equal(signal.aborted, true);
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(record.cancelled, true);
  // An answer that only starts after the deadline is not read, and its reader is cancelled.
  const lateRecord = { cancelled: false };
  const late = new FetchTransport(ORIGIN, { timeoutMs: 50, fetch: async () => {
    await new Promise((resolve) => setTimeout(resolve, 120));
    return endless(lateRecord);
  } });
  assert.equal((await assert.rejects(late.send('GET', '/a', {}, new Uint8Array(0)))).name, 'TimeoutError');
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal(lateRecord.cancelled, true);
  // An answer in time leaves the signal alone.
  let calm = null;
  const inTime = new FetchTransport(ORIGIN, { timeoutMs: 50, fetch: async (url, options) => {
    calm = options.signal;
    return new globalThis.Response('ok', { status: 200 });
  } });
  await inTime.send('GET', '/a', {}, new Uint8Array(0));
  await new Promise((resolve) => setTimeout(resolve, 120));
  assert.equal(calm.aborted, false);
  // A fetch that never answers at all is ended the same way.
  const silent = new FetchTransport(ORIGIN, { timeoutMs: 50, fetch: () => new Promise(() => {}) });
  assert.equal((await assert.rejects(silent.send('GET', '/a', {}, new Uint8Array(0)))).name, 'TimeoutError');
  // An answer in time is not disturbed.
  const quick = new FetchTransport(ORIGIN, { timeoutMs: 50, fetch: async () => new globalThis.Response('ok', { status: 200 }) });
  assert.equal(text((await quick.send('GET', '/a', {}, new Uint8Array(0))).body), 'ok');
});

test('flow: a token request that times out does not stop the next one', async () => {
  const keys = await MemoryActorKeyStore.create();
  const token = await clientToken(keys, 'ada', { now: 1790000000 });
  const record = { cancelled: false };
  let tokenRequests = 0;
  const transport = new FetchTransport(ORIGIN, { timeoutMs: 50, fetch: async (url) => {
    if (!url.endsWith('/actor/token')) return new globalThis.Response('{}', { status: 200 });
    tokenRequests += 1;
    return tokenRequests === 1 ? endless(record) : new globalThis.Response(JSON.stringify({ token }), { status: 200 });
  } });
  const client = new ActorClient(ORIGIN, 'ada', keys, { transport, clock: () => 1790000000 });
  const stalled = await assert.rejects(client.send('GET', '/things'));
  // The token answer's status arrived and its body stalled.
  assert.equal([stalled.name, stalled.cause?.name], ['IncompleteAnswerError', 'TimeoutError']);
  assert.equal((await client.send('GET', '/things')).status, 200);
  assert.equal(tokenRequests, 2);
});

test('parts: an answer that arrives in pieces is read whole and in order, and no body is an empty body', async () => {
  const pieces = [utf8('one,'), utf8('two-two,'), utf8('3')];
  const transport = new FetchTransport(ORIGIN, { fetch: async (url) => {
    if (url.endsWith('/none')) return { status: 204, headers: new Headers(), body: null };
    let next = 0;
    return {
      status: 200,
      headers: new Headers({ 'X-Thing': 'v' }),
      body: { getReader: () => ({
        read: async () => (next < pieces.length ? { done: false, value: pieces[next++] } : { done: true, value: undefined }),
        cancel: async () => {},
      }) },
    };
  } });
  const whole = await transport.send('GET', '/a', {}, new Uint8Array(0));
  assert.equal([whole.status, whole.header('x-thing'), text(whole.body)], [200, 'v', 'one,two-two,3']);
  const none = await transport.send('GET', '/none', {}, new Uint8Array(0));
  assert.equal([none.status, none.body.length], [204, 0]);
});

test('parts: the timeout is a number of milliseconds a timer can keep', () => {
  for (const timeoutMs of [0, -1, 0.5, NaN, Infinity, 2147483648, null, '30000']) {
    assert.throws(() => new FetchTransport(ORIGIN, { timeoutMs }), String(timeoutMs));
  }
  for (const timeoutMs of [1, 30000, 2147483647]) new FetchTransport(ORIGIN, { timeoutMs });
});

test('flow: a version 2 proof for host A is accepted at A and refused at B, which admits the same key', async () => {
  const clock = new Clock();
  const keys = await MemoryActorKeyStore.create();
  const hostA = new StandInHost({ clock: clock.read, admitEveryone: true, acceptedProofVersions: [2], requestProofAudience: 'https://a.example.test' });
  const hostB = new StandInHost({ clock: clock.read, admitEveryone: true, acceptedProofVersions: [2], requestProofAudience: 'https://b.example.test' });
  const toA = new ActorClient('https://a.example.test', 'ada', keys,
    { audience: hostA.audience, clock: clock.read, transport: hostA.transport(), proofVersion: 2 });
  await toA.register();
  assert.equal((await toA.send('GET', '/things')).status, 200);
  // The same client's proofs, for A, delivered to B: B registers the same key, and still refuses them.
  const misdelivered = new ActorClient('https://a.example.test', 'ada', keys,
    { audience: hostB.audience, clock: clock.read, transport: hostB.transport(), proofVersion: 2 });
  await misdelivered.register();
  assert.equal((await misdelivered.send('GET', '/things')).status, 401);
  // Signed for B, they are accepted there.
  const toB = new ActorClient('https://a.example.test', 'ada', keys,
    { audience: hostB.audience, clock: clock.read, transport: hostB.transport(), proofVersion: 2, proofAudience: 'HTTPS://B.Example.Test:443' });
  assert.equal((await toB.send('GET', '/things')).status, 200);
});

test('parts: version 1 is the default and sends no version header; version 2 sends it and names the host', async () => {
  const keys = await MemoryActorKeyStore.create();
  const fixed = { clock: () => 1790000000, nonceSource: () => 'fixed-nonce-0001' };
  const v1 = await new ProofSigner(keys, fixed).sign('POST', '/a', utf8('{}'));
  assert.equal('X-Bam-Proof-Version' in v1, false);
  const signer = new ProofSigner(keys, { ...fixed, version: 2, audience: 'https://www.bamapps.net/' });
  assert.equal([signer.version, signer.audience], [2, 'https://www.bamapps.net']);
  const v2 = await signer.sign('POST', '/a', utf8('{}'));
  assert.equal(v2['X-Bam-Proof-Version'], '2');
  const judge = (headers, options) => judgeProof('POST', '/a', utf8('{}'), lowered(headers), keys.publicKey(), 1790000000, new Set(), 300, options);
  const rollover = { acceptedVersions: [1, 2], audience: 'https://www.bamapps.net' };
  assert.equal(await judge(v2, rollover), true);
  assert.equal(await judge(v1, rollover), true);
  assert.equal(await judge(v2, { acceptedVersions: [1, 2], audience: 'https://www.whoiam.is' }), false);
  assert.equal(await judge(v1, { acceptedVersions: [2], audience: 'https://www.bamapps.net' }), false);
  const { 'X-Bam-Proof-Version': _dropped, ...stripped } = v2;
  assert.equal(await judge(stripped, rollover), false);
});

test('parts: the client signs version 2 for the origin it calls unless told otherwise, and never lowers the version', async () => {
  const keys = await MemoryActorKeyStore.create();
  // Each answer is a refusal asking for version 1. A client-signed request is not tried again, so one answer each.
  const refusal = () => new Response(401, { 'bam-proof-versions': '1', 'content-type': 'application/problem+json' }, utf8('{"detail":"version"}'));
  const transport = new RecordingTransport([refusal(), refusal()]);
  const client = new ActorClient('https://api.example.test', 'ada', keys,
    { audience: 'https://api.example.test', transport, serverTokens: false, proofVersion: 2 });
  await client.send('GET', '/a');
  const sent = lowered(transport.sent[0].headers);
  assert.equal(sent['x-bam-proof-version'], '2');
  assert.equal(await judgeProof('GET', '/a', new Uint8Array(0), sent, keys.publicKey(), Number(sent['x-bam-timestamp']), new Set(), 300,
    { acceptedVersions: [2], audience: 'https://api.example.test' }), true);
  // The host answered Bam-Proof-Versions: 1. The next request is still version 2.
  await client.send('GET', '/b');
  assert.equal(transport.sent.length, 2);
  for (const request of transport.sent) assert.equal(lowered(request.headers)['x-bam-proof-version'], '2');
  assert.throws(() => new ActorClient('https://api.example.test', 'ada', keys, { proofVersion: 3 }));
  assert.throws(() => new ActorClient('https://api.example.test', 'ada', keys, { proofAudience: 'https://api.example.test' }));
  assert.throws(() => new ActorClient('https://api.example.test', 'ada', keys, { proofVersion: 1, proofAudience: 'https://api.example.test' }));
  assert.throws(() => new ActorClient('https://api.example.test', 'ada', keys, { proofVersion: 2, proofAudience: 'https://api.example.test/base' }));
});
