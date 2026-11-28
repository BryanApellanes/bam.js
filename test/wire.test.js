// What the client writes and reads, held to the recorded messages, and the stand-in host held to the
// answers the specification lists for /actor/register and /actor/token.
//
// A flow test only means something if the stand-in refuses what a real host refuses. The tests here pin
// that, so a client that drops a required property or the Content-Type header fails the suite.
import {
  ActorClient, BamError, MemoryActorKeyStore, Response, b64Decode, b64urlDecode, clientToken, decodeToken, encodeToken,
  utf8, verifyToken,
} from '../src/index.js';
import { RecordingTransport, assert, readVector, test } from './support/harness.js';
import { StandInHost } from './support/standin.js';

const ORIGIN = 'https://api.example.test';
const JSON_HEADERS = { 'content-type': 'application/json' };
const NOW = 1790000000;
const text = (bytes) => new TextDecoder().decode(bytes);
const body = (value) => utf8(typeof value === 'string' ? value : JSON.stringify(value));
const issued = (token) => new Response(200, {}, body({ token, expiresUtc: '2026-09-21T14:58:20.1234567+00:00',
  keyFingerprint: '0'.repeat(64) }));
const CLAIMS = { sub: 'ada', sid: 's', iss: 'bam', iat: NOW, exp: NOW + 2700 };

const messages = await readVector('messages.json');
const recorded = (kind, accepted) => messages.requests
  .filter((request) => request.kind === kind && request.accepted === accepted).map((request) => JSON.parse(request.json));

async function clientWith(...answers) {
  const keys = await MemoryActorKeyStore.create();
  const transport = new RecordingTransport(answers);
  return { keys, transport, client: new ActorClient(ORIGIN, 'ada', keys, { transport, clock: () => NOW }) };
}

async function tokenWith(changes = {}) {
  const claims = { ...CLAIMS, ...changes };
  for (const name of Object.keys(claims)) if (claims[name] === null) delete claims[name];
  const signer = await MemoryActorKeyStore.create();
  return encodeToken(claims, (data) => signer.sign(data));
}

test('messages: the client writes the recorded registration', async () => {
  const { keys, transport, client } = await clientWith(new Response(200, {}, body('{"keySetHandle":"ada"}')));
  await client.register();
  const sent = transport.sent[0];
  const written = JSON.parse(text(sent.body));
  assert.equal([sent.method, sent.target, sent.headers['Content-Type']], ['POST', '/actor/register', 'application/json']);
  assert.equal(Object.keys(written).sort(), Object.keys(recorded('register', true)[0]).sort());
  assert.equal([written.KeySetHandle, written.PublicRsaKeyPem], ['ada', '']);
  assert.equal(written.PublicEccKeyPem, keys.publicKeyPem());
  assert.ok(written.PublicEccKeyPem.startsWith('-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE'));
});

test('messages: the client writes the recorded token request', async () => {
  const keys = await MemoryActorKeyStore.create();
  const transport = new RecordingTransport([issued(await clientToken(keys, 'ada', { now: NOW }))]);
  await new ActorClient(ORIGIN, 'ada', keys, { audience: 'aud', transport }).token();
  const sent = transport.sent[0];
  const written = JSON.parse(text(sent.body));
  assert.equal([sent.method, sent.target, sent.headers['Content-Type']], ['POST', '/actor/token', 'application/json']);
  assert.equal(Object.keys(written).sort(), Object.keys(recorded('token', true)[0]).sort());
  assert.ok(await verifyToken(written.ClientToken, keys.publicKey()));
  assert.equal(decodeToken(written.ClientToken).aud, 'aud');
});

test('messages: the client writes the invocation as the specification shows it', async () => {
  const { transport, client } = await clientWith(issued(await tokenWith()), new Response(200, {}, body('null')));
  assert.equal(await client.invoke('Sample.Greeter+Greet, Sample', { name: 'Ada' }), null);
  const sent = transport.sent[1];
  assert.equal([sent.method, sent.target, sent.headers['Content-Type']], ['POST', '/invoke', 'application/json']);
  assert.equal(text(sent.body), '{"OperationIdentifier":"Sample.Greeter+Greet, Sample","Arguments":{"name":"Ada"}}');
});

test('messages: the client reads each recorded token answer', async () => {
  // The expiry comes from the token, so the seven-digit fraction a real host writes is never parsed.
  const answers = messages.responses.filter((response) => response.kind === 'token');
  assert.ok(answers.some((answer) => answer.expiresUtc.includes('.')));
  for (const answer of answers) {
    const token = await tokenWith();
    const { client } = await clientWith(new Response(200, {}, body(answer.json.replace('"a.b.c"', JSON.stringify(token)))));
    assert.equal(await client.token(), token, answer.name);
    assert.equal(client.tokenExpires, NOW + 2700, answer.name);
    // The listed values are the ones in the recorded text.
    const written = JSON.parse(answer.json);
    assert.equal([written.token, written.expiresUtc, written.keyFingerprint],
      [answer.token, answer.expiresUtc, answer.keyFingerprint], answer.name);
  }
});

test('messages: the client reads the recorded registration and refusal', async () => {
  const registered = messages.responses.find((response) => response.kind === 'register');
  const refused = messages.responses.find((response) => response.kind === 'failure');
  const { client } = await clientWith(new Response(200, {}, body(registered.json)), new Response(401, {}, body(refused.json)));
  assert.equal(await client.register(), registered.keySetHandle);
  const error = await assert.rejects(client.token());
  assert.equal([error.status, error.detail], [401, refused.message]);
});

test('stand-in: each recorded request is accepted or refused as recorded', async () => {
  let checked = 0;
  for (const request of messages.requests) {
    const target = request.kind === 'register' ? '/actor/register' : '/actor/token';
    const reply = await new StandInHost().respond('POST', target, JSON_HEADERS, body(request.json));
    // A body the host can read gets to the handler, which answers with a JSON body of its own: the recorded
    // key and token are placeholders, so that answer is a refusal. A body it cannot read is answered 400
    // with nothing, before the handler.
    const beforeHandler = reply.status === 400 && reply.body.length === 0;
    assert.equal(!beforeHandler, request.accepted, request.name);
    assert.equal(reply.json, request.accepted, request.name);
    checked += 1;
  }
  assert.ok(checked >= 5);
});

test('stand-in: a request without a content type is 415, and one that is not JSON is refused', async () => {
  const host = new StandInHost();
  for (const target of ['/actor/register', '/actor/token']) {
    const missing = await host.respond('POST', target, {}, body('{}'));
    assert.equal([missing.status, missing.body.length], [415, 0]);
    const notJson = await host.respond('POST', target, JSON_HEADERS, body('not json'));
    assert.equal([notJson.status, notJson.body.length], [400, 0]);
    for (const odd of ['[1]', 'null', '"text"']) {
      assert.equal((await host.respond('POST', target, JSON_HEADERS, body(odd))).status, 400, odd);
    }
    const plain = await host.respond('POST', target, { 'content-type': 'text/plain' }, body('{}'));
    assert.equal([plain.status, text(plain.body)], [401, 'Authentication failed.']);
  }
});

test('stand-in: the unreadable tokens are refused though signed', async () => {
  const tokens = await readVector('tokens.json');
  const keys = await readVector('keys.json');
  const actor = b64Decode(keys.keys.find((key) => key.name === 'actor').spkiNamedCurveBase64);
  const host = new StandInHost({ audience: 'https://api.example.test', clock: () => NOW });
  host.registered.set('ada', actor);
  host.admit('ada');
  const ask = async (token) => (await host.respond('POST', '/actor/token', JSON_HEADERS, body({ ClientToken: token }))).status;
  assert.equal(await ask(tokens.cases[0].token), 200);
  assert.ok(tokens.unreadable.length >= 5);
  for (const item of tokens.unreadable) assert.equal(await ask(item.token), 401, item.name);
});

test('answers: a 200 that is not JSON is a BamError', async () => {
  for (const answer of ['', '<html>proxy</html>']) {
    for (const call of ['register', 'token']) {
      const { client } = await clientWith(new Response(200, {}, body(answer)));
      const error = await assert.rejects(client[call]());
      assert.ok(error instanceof BamError, `${call} ${answer}`);
    }
  }
  const token = await tokenWith();
  const html = await clientWith(issued(token), new Response(200, {}, body('<html>proxy</html>')));
  assert.ok((await assert.rejects(html.client.invoke('A+B, C'))) instanceof BamError);
  const notUtf8 = await clientWith(issued(token), new Response(200, {}, new Uint8Array([0x22, 0xff, 0x22])));
  assert.ok((await assert.rejects(notUtf8.client.invoke('A+B, C'))) instanceof BamError);
  const empty = await clientWith(issued(token), new Response(200));
  assert.equal(await empty.client.invoke('A+B, C'), null);
});

test('answers: a token that cannot be read is a BamError', async () => {
  const tokens = ['not-a-token', 'a.b.c', await tokenWith({ exp: null }), await tokenWith({ exp: 'soon' }),
    await tokenWith({ exp: 1.5 }), await tokenWith({ sub: null }), await tokenWith({ iat: null })];
  for (const token of tokens) {
    const { client } = await clientWith(issued(token));
    const error = await assert.rejects(client.token());
    assert.ok(error instanceof BamError, token.slice(0, 24));
    assert.equal(error.status, 200);
  }
  const { client } = await clientWith(new Response(200, {}, body({ token: 7 })));
  assert.ok((await assert.rejects(client.token())) instanceof BamError);
});

test('answers: a refusal with odd contents is reported and never throws anything else', async () => {
  const cases = [
    [new Response(401, {}, body('{"messages":[1,2]}')), '{"messages":[1,2]}', null],
    [new Response(401, {}, body('{"messages":["a",3,"b"]}')), 'a b', null],
    [new Response(400, {}, body('{"detail":7}')), '{"detail":7}', null],
    [new Response(400, {}, body('{"Detail":"upper"}')), 'upper', null],
    [new Response(400, {}, body('[1]')), '[1]', null],
    [new Response(400, {}, body('null')), 'null', null],
    [new Response(503, { 'retry-after': '²' }, new Uint8Array(0)), 'The host gave no reason.', null],
    [new Response(503, { 'retry-after': '12' }, new Uint8Array([0xff, 0xfe])), '��', 12],
    [new Response(503, { 'retry-after': 'Wed, 21 Oct 2026 07:28:00 GMT' }, new Uint8Array(0)), 'The host gave no reason.', null],
  ];
  for (const [response, detail, retryAfter] of cases) {
    const { client } = await clientWith(response);
    const error = await assert.rejects(client.token());
    assert.ok(error instanceof BamError);
    assert.equal([error.detail, error.retryAfter], [detail, retryAfter]);
  }
});

test('answers: send throws when the renewal after a 401 is refused', async () => {
  const { client } = await clientWith(issued(await tokenWith()), new Response(401, {}, body('Authentication failed.')),
    new Response(401, {}, body('{"messages":["Authentication failed."]}')));
  const error = await assert.rejects(client.send('GET', '/things'));
  assert.ok(error instanceof BamError);
  assert.equal(error.status, 401);
});

test('answers: a second 401 is returned, not tried a third time', async () => {
  const unauthorized = () => new Response(401, {}, body('Authentication failed.'));
  const { client, transport } = await clientWith(issued(await tokenWith()), unauthorized(), issued(await tokenWith()), unauthorized());
  assert.equal((await client.send('GET', '/things')).status, 401);
  assert.equal(transport.sent.length, 4);
});

test("shape: the client's own headers win whatever the case", async () => {
  const token = await tokenWith();
  const { client, transport } = await clientWith(issued(token), new Response(200));
  await client.send('GET', '/things', { headers: { authorization: 'Bearer mine', 'X-BAM-TIMESTAMP': '1', 'X-Trace': 't' } });
  const sent = transport.sent[1].headers;
  assert.equal(Object.keys(sent).map((name) => name.toLowerCase()).sort(), ['authorization', 'x-bam-body-signature',
    'x-bam-body-signature-algorithm', 'x-bam-proof-nonce', 'x-bam-timestamp', 'x-trace']);
  assert.equal(sent.Authorization, 'Bearer ' + token);
  assert.equal(sent['X-Bam-Timestamp'], String(NOW));
});

test('shape: the method is sent as it is signed, and a string body as UTF-8', async () => {
  const { client, transport } = await clientWith(issued(await tokenWith()), new Response(200));
  await client.send('put', '/a', { body: 'café' });
  assert.equal(transport.sent[1].method, 'PUT');
  assert.equal(transport.sent[1].body, new Uint8Array([0x63, 0x61, 0x66, 0xc3, 0xa9]));
});

test('shape: one refused token is renewed once', async () => {
  const first = await tokenWith({ sid: '1' });
  const second = await tokenWith({ sid: '2' });
  const { client, transport } = await clientWith(issued(first), issued(second));
  assert.equal(await client.token(), first);
  assert.equal(await client.token({ renew: true, refused: first }), second);
  assert.equal(await client.token({ renew: true, refused: first }), second);
  assert.equal(transport.sent.length, 2);
});

test('shape: base64url is read strictly', async () => {
  assert.equal(text(b64urlDecode('aGk')), 'hi');
  for (const bad of ['aGk=', 'aG k', 'aGk\n', 'a', 'aG+k', 'aG/k', null, 7]) assert.throws(() => b64urlDecode(bad), String(bad));
  for (const bad of ['aGk', 'aG k=', 'aGk=\n', 'aG-k', '====']) assert.throws(() => b64Decode(bad), bad);
  const keys = await MemoryActorKeyStore.create();
  const token = await clientToken(keys, 'ada');
  assert.equal(await verifyToken(token, keys.publicKey()), true);
  assert.equal(await verifyToken(token + '=', keys.publicKey()), false);
  assert.equal(await verifyToken(token + '!!', keys.publicKey()), false);
  assert.equal(await verifyToken(null, keys.publicKey()), false);
  for (const bad of [null, 'a.b', 'a.b.c', 'a.' + 'W10' + '.c', 'a.' + 'bnVsbA' + '.c']) assert.throws(() => decodeToken(bad), String(bad));
});

test('shape: a key store never hands out its private key', async () => {
  const keys = await MemoryActorKeyStore.create();
  assert.equal(JSON.stringify(keys), '{}');
  assert.equal(Object.keys(keys).length, 0);
  const copy = keys.publicKey();
  copy.fill(0);
  assert.notEqual(keys.publicKey(), copy);
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign']);
  await assert.rejects(MemoryActorKeyStore.fromKeyPair(pair));
});
