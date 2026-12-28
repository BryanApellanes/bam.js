// BAM-CLIENT-STATEMENT-1 against the shared vectors (bam.protocol#237), and the rules the vectors don't spell out.
import {
  ClientStatementMemory, ClientStatementRefusal, VerifiedClientStatement, b64Decode, b64urlDecode, b64urlEncode, fromHex,
  isVerifiedClientStatement, pageStatementMemory, readHostKeys, toHex, utf8, verifyClientStatement,
} from '../src/index.js';
import { assert, test } from './support/harness.js';
import {
  AUDIENCE, HOST_PIN, NOW, SERVICE, bodyOf, hostKeys, optionsFor, pinOf, sha256Hex, signStatement, statementVectors,
} from './support/statements.js';

const V = statementVectors;
const lastLine = (statement) => Number(statement.split('\n').at(-1));

async function refusalOf(promise) {
  const error = await assert.rejects(promise);
  assert.ok(error instanceof ClientStatementRefusal, `expected a ClientStatementRefusal, got ${error}`);
  return error;
}

const verifyCase = (item, memory = new ClientStatementMemory(), overrides = {}) => verifyClientStatement({
  ...optionsFor({ ...item.client, ...overrides }, memory), header: item.header, body: bodyOf(item.body),
});

test('statement vectors: the file is the one these tests were written for', () => {
  assert.equal(V.statementTag, 'BAM-CLIENT-STATEMENT-1');
  assert.equal(V.futureLimitSeconds, 300);
  assert.equal([V.accepted.length, V.refused.length, V.sequences.length], [7, 19, 22]);
  assert.equal(V.sequences.length, 22);
  assert.equal(V.sequences.reduce((total, sequence) => total + sequence.steps.length, 0), 55);
});

for (const item of V.accepted) {
  test(`statement vectors: accepted: ${item.name}`, async () => {
    const memory = new ClientStatementMemory();
    const result = await verifyCase(item, memory);
    assert.ok(isVerifiedClientStatement(result));
    assert.equal(result.list, item.reportedList);
    assert.equal(result.listChange, null);
    assert.equal(result.signedAt, lastLine(item.statement));
    assert.equal(result.audience, item.client.configuredAudience);
    assert.equal([result.service, result.language], [item.client.askedService, item.client.askedLanguage]);
    assert.equal(result.body, bodyOf(item.body));
    assert.equal(result.bodyHash, item.statement.split('\n')[5]);
    // What was signed is the statement the vector states.
    const [statement, signature] = item.header.split('.');
    assert.equal(toHex(b64urlDecode(statement)), item.statementUtf8Hex);
    if (item.signatureDerHex) assert.equal(b64urlDecode(signature), fromHex(item.signatureDerHex));
    // Accepted statements are remembered.
    assert.equal(memory.recall(result.audience, result.service, result.language, result.list),
      { signedAt: result.signedAt, bodyHash: result.bodyHash });
  });
}

for (const item of V.refused) {
  test(`statement vectors: refused (${item.reason}): ${item.name}`, async () => {
    const memory = new ClientStatementMemory();
    const refusal = await refusalOf(verifyCase(item, memory));
    assert.equal(refusal.reason, item.reason, refusal.message);
    // Nothing refused is remembered.
    for (const list of ['Read', 'Execute', 'Write', 'all']) assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', list), null);
    assert.equal(memory.lastList(AUDIENCE, SERVICE, 'json'), null);
  });
}

for (const sequence of V.sequences) {
  test(`statement vectors: sequence: ${sequence.name}`, async () => {
    const memory = new ClientStatementMemory();
    for (const [index, step] of sequence.steps.entries()) {
      // Each step names what the client was configured with and asked for: audience, service, language, list and time.
      const client = { ...sequence.client, ...step };
      // The header was signed with the step's key; the statement it carries is the one the step states.
      assert.equal(new TextDecoder().decode(b64urlDecode(step.header.split('.')[0])), step.statement, `step ${index}`);
      assert.ok(V.keys.some((key) => key.name === step.signingKey), `step ${index}`);
      const verifying = verifyClientStatement({ ...optionsFor(client, memory), header: step.header, body: bodyOf(step.body) });
      if (step.expect === 'accepted') {
        const result = await verifying;
        assert.equal(result.signedAt, lastLine(step.statement), `step ${index}`);
        assert.equal(result.list, step.reportedList, `step ${index}`);
        assert.equal(result.listChange, step.listChange, `step ${index}`);
      } else {
        assert.equal((await refusalOf(verifying)).reason, step.reason, `step ${index}`);
      }
    }
  });
}

test('statement: a change of list is reported, naming both, and not refused', async () => {
  const sequence = V.sequences.find((item) => item.name === 'a change of list is accepted, reported, and remembered per list');
  const memory = new ClientStatementMemory();
  const results = [];
  for (const step of sequence.steps) {
    const client = { ...sequence.client, ...step };
    if (step.expect !== 'accepted') continue;
    results.push(await verifyClientStatement({ ...optionsFor(client, memory), header: step.header, body: bodyOf(step.body) }));
  }
  assert.equal(results[0].listChange, null);
  assert.equal(results[1].list, 'Read');
  assert.equal(results[1].listChange, { from: 'Execute', to: 'Read' });
  assert.equal(results[2].listChange, { from: 'Read', to: 'Execute' });
  // Each list keeps its own time.
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Execute').signedAt, NOW + 10);
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Read').signedAt, NOW - 10);
});

test('statement: the same list again is not a change', async () => {
  const memory = new ClientStatementMemory();
  const body = bodyOf('served');
  const options = { hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json', clock: () => NOW, memory };
  await verifyClientStatement({ ...options, body, header: await signStatement(body) });
  const again = await verifyClientStatement({ ...options, body, header: await signStatement(body, { signedAt: NOW + 1 }) });
  assert.equal(again.listChange, null);
});

test('statement: accepting an older statement with the same body never moves the remembered time back', async () => {
  const memory = new ClientStatementMemory();
  const served = bodyOf('served');
  const previous = bodyOf('previous');
  const options = { hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json', clock: () => NOW, memory };
  await verifyClientStatement({ ...options, body: served, header: await signStatement(served, { signedAt: NOW }) });
  await verifyClientStatement({ ...options, body: served, header: await signStatement(served, { signedAt: NOW - 100 }) });
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Execute').signedAt, NOW);
  // Had the time moved back to NOW - 100, this would pass.
  const refusal = await refusalOf(verifyClientStatement({ ...options, body: previous, header: await signStatement(previous, { signedAt: NOW - 50 }) }));
  assert.equal(refusal.reason, 'older');
  assert.ok(refusal.message.includes(String(NOW - 50)) && refusal.message.includes(String(NOW)), 'the message names both times');
});

const roundTwoOptions = (memory) => ({ hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json',
  clock: () => NOW, memory });

test('statement: the same-body exception compares only with the newest accepted body', async () => {
  const memory = new ClientStatementMemory();
  const options = roundTwoOptions(memory);
  const a = bodyOf('previous');
  const b = bodyOf('served');
  const oldA = await signStatement(a, { signedAt: NOW - 20 });
  await verifyClientStatement({ ...options, body: a, header: oldA });
  await verifyClientStatement({ ...options, body: b, header: await signStatement(b, { signedAt: NOW - 10 }) });
  // A was accepted once, but B is now the newest, so an old A statement is older.
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body: a, header: oldA }))).reason, 'older');
});

test('statement: after an equal time with another body, the later body is the one remembered', async () => {
  const memory = new ClientStatementMemory();
  const options = roundTwoOptions(memory);
  const served = bodyOf('served');
  const previous = bodyOf('previous');
  await verifyClientStatement({ ...options, body: served, header: await signStatement(served) });
  await verifyClientStatement({ ...options, body: previous, header: await signStatement(previous) });
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Execute'), { signedAt: NOW, bodyHash: await sha256Hex(previous) });
  // So an older statement over the first body is no longer the same body.
  const old = await signStatement(served, { signedAt: NOW - 10 });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body: served, header: old }))).reason, 'older');
});

test('statement: a statement refused as older is refused again when resent', async () => {
  const memory = new ClientStatementMemory();
  const options = roundTwoOptions(memory);
  const served = bodyOf('served');
  const previous = bodyOf('previous');
  await verifyClientStatement({ ...options, body: served, header: await signStatement(served) });
  const old = await signStatement(previous, { signedAt: NOW - 10 });
  for (let attempt = 0; attempt < 3; attempt++) {
    assert.equal((await refusalOf(verifyClientStatement({ ...options, body: previous, header: old }))).reason, 'older', `attempt ${attempt}`);
  }
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Execute'), { signedAt: NOW, bodyHash: await sha256Hex(served) });
});

test('statement: returning to an earlier list uses the time kept for that list', async () => {
  const memory = new ClientStatementMemory();
  const options = roundTwoOptions(memory);
  const served = bodyOf('served');
  const previous = bodyOf('previous');
  await verifyClientStatement({ ...options, body: served, header: await signStatement(served, { list: 'Execute', signedAt: NOW }) });
  const read = await verifyClientStatement({ ...options, body: previous,
    header: await signStatement(previous, { list: 'Read', signedAt: NOW - 100 }) });
  assert.equal(read.listChange, { from: 'Execute', to: 'Read' });
  // Back to Execute with an Execute statement older than the one accepted for Execute, and another body.
  const back = signStatement(previous, { list: 'Execute', signedAt: NOW - 50 });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body: previous, header: await back }))).reason, 'older');
  // Read's own time is untouched by Execute's.
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Read').signedAt, NOW - 100);
});

test('statement: a body-hash refusal is not remembered, and servedSpaced is then accepted on its own bytes', async () => {
  const memory = new ClientStatementMemory();
  const options = roundTwoOptions(memory);
  const served = bodyOf('served');
  const spaced = bodyOf('servedSpaced');
  const wrong = await signStatement(served, { signedAt: NOW + 60, bodyHash: await sha256Hex(spaced) });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body: served, header: wrong }))).reason, 'body-hash');
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Execute'), null);
  await verifyClientStatement({ ...options, body: spaced, header: await signStatement(spaced, { signedAt: NOW }) });
});

test('statement: several copies of one host started at different times do not lock the client out', async () => {
  const memory = new ClientStatementMemory();
  const body = bodyOf('served');
  const options = { hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json', clock: () => NOW, memory };
  const copies = await Promise.all([NOW - 3600, NOW - 60, NOW].map((signedAt) => signStatement(body, { signedAt })));
  for (let round = 0; round < 3; round++) {
    for (const header of [copies[2], copies[0], copies[1]]) await verifyClientStatement({ ...options, body, header });
  }
  // A new build is accepted too, and then the old body is not.
  const previous = bodyOf('previous');
  await verifyClientStatement({ ...options, body: previous, header: await signStatement(previous, { signedAt: NOW + 30 }) });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body, header: copies[2] }))).reason, 'older');
});

test('statement: a time too far ahead is refused, never remembered, and accepted once the clock catches up', async () => {
  const memory = new ClientStatementMemory();
  const body = bodyOf('served');
  const header = await signStatement(body, { signedAt: NOW + 301 });
  const options = { hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json', memory };
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body, header, clock: () => NOW }))).reason, 'future');
  assert.equal(memory.recall(AUDIENCE, SERVICE, 'json', 'Execute'), null);
  assert.equal(memory.lastList(AUDIENCE, SERVICE, 'json'), null);
  await verifyClientStatement({ ...options, body, header, clock: () => NOW + 1 });
  // The limit counts fractions of a second: 300.5 seconds ahead is too far.
  const ahead = await signStatement(body, { signedAt: NOW + 400 });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body, header: ahead, clock: () => NOW + 99.5 }))).reason, 'future');
});

test('statement: the body is hashed as received, never re-serialized', async () => {
  // The same description with a space after one comma: equal as JSON, different bytes.
  const served = bodyOf('served');
  const text = new TextDecoder().decode(served);
  const spaced = utf8(text.replace('","', '", "'));
  assert.equal(JSON.stringify(JSON.parse(new TextDecoder().decode(spaced))), JSON.stringify(JSON.parse(text)));
  const options = { hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json', clock: () => NOW };
  const header = await signStatement(spaced);
  const accepted = await verifyClientStatement({ ...options, body: spaced, header, memory: new ClientStatementMemory() });
  assert.equal(accepted.body, spaced);
  const refused = await refusalOf(verifyClientStatement({ ...options, body: served, header, memory: new ClientStatementMemory() }));
  assert.equal(refused.reason, 'body-hash');
});

test('statement: a body given as text is refused, since its bytes may not be the ones signed', async () => {
  const item = V.accepted[0];
  await assert.rejects(verifyClientStatement({ ...optionsFor(item.client, new ClientStatementMemory()), header: item.header,
    body: new TextDecoder().decode(bodyOf(item.body)) }));
});

test('statement: nothing is pinned on first use; pins are required, and only a pinned key counts', async () => {
  const item = V.accepted[0];
  const options = optionsFor(item.client, new ClientStatementMemory());
  for (const pins of [[], undefined, ['not hex']]) {
    await assert.rejects(verifyClientStatement({ ...options, pins, header: item.header, body: bodyOf(item.body) }), String(pins));
  }
  // The signing key offered but not pinned: refused, and the stranger's pin doesn't help.
  const refusal = await refusalOf(verifyClientStatement({ ...options, pins: [pinOf('client-statement stranger')], header: item.header,
    body: bodyOf(item.body) }));
  assert.equal(refusal.reason, 'signature');
  // A pin in upper case is the same pin.
  await verifyClientStatement({ ...options, pins: [HOST_PIN.toUpperCase()], header: item.header, body: bodyOf(item.body) });
});

test('statement: the version line is checked before the line count', async () => {
  const body = bodyOf('served');
  const options = { hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json', clock: () => NOW,
    memory: new ClientStatementMemory() };
  const header = await signStatement(body, { tag: 'BAM-CLIENT-STATEMENT-10' });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body, header }))).reason, 'version');
  const bom = await signStatement(body, { tag: '﻿BAM-CLIENT-STATEMENT-1' });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body, header: bom }))).reason, 'version');
});

test('statement: the signature is checked before the statement is read', async () => {
  // A malformed statement with a bad signature is refused for its signature.
  const header = b64urlEncode(utf8('not a statement')) + '.' + b64urlEncode(new Uint8Array(70));
  const options = { hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: SERVICE, language: 'json', clock: () => NOW,
    memory: new ClientStatementMemory() };
  assert.equal((await refusalOf(verifyClientStatement({ ...options, body: bodyOf('served'), header }))).reason, 'signature');
  // Padding, or two dots, is malformed.
  const good = V.accepted[0].header;
  for (const bad of [good + '=', good.replace('.', '..'), good + '.x']) {
    assert.equal((await refusalOf(verifyClientStatement({ ...options, body: bodyOf('served'), header: bad }))).reason, 'malformed');
  }
});

test('statement: a VerifiedClientStatement cannot be made or copied by hand', async () => {
  const result = await verifyCase(V.accepted[0]);
  assert.throws(() => new VerifiedClientStatement(Symbol('mint'), {}, new Uint8Array(0)));
  assert.equal(isVerifiedClientStatement({ ...result, body: result.body }), false);
  assert.equal(isVerifiedClientStatement(Object.create(VerifiedClientStatement.prototype)), false);
  assert.ok(Object.isFrozen(result));
  // The body handed out is a copy.
  result.body[0] ^= 1;
  assert.equal(result.body, bodyOf('served'));
});

test('statement: the page memory is shared until forget() clears it', async () => {
  pageStatementMemory.forget();
  const item = V.accepted[0];
  const options = { ...optionsFor(item.client), memory: undefined };
  delete options.memory;
  await verifyClientStatement({ ...options, header: item.header, body: bodyOf(item.body) });
  assert.equal(pageStatementMemory.recall(AUDIENCE, SERVICE, 'json', 'Execute').signedAt, NOW);
  const previous = bodyOf('previous');
  const older = await signStatement(previous, { signedAt: NOW - 10 });
  assert.equal((await refusalOf(verifyClientStatement({ ...options, header: older, body: previous }))).reason, 'older');
  pageStatementMemory.forget();
  await verifyClientStatement({ ...options, header: older, body: previous });
  pageStatementMemory.forget();
});

test('statement: readHostKeys reads /actor/server-key and ignores the fingerprints it states', () => {
  const [current, next] = V.keys;
  const spki = (key) => key.spkiBase64url;
  assert.equal(b64urlDecode(current.spkiBase64url), b64Decode(current.spkiNamedCurveBase64));
  const keys = readHostKeys({ current: { publicKey: spki(current), fingerprint: '0'.repeat(64) }, next: { publicKey: spki(next) } });
  assert.equal(keys, [b64Decode(current.spkiNamedCurveBase64), b64Decode(next.spkiNamedCurveBase64)]);
  assert.throws(() => readHostKeys({}));
  assert.throws(() => readHostKeys({ current: { publicKey: 'AAAA' } }));
  // A next key that can't be read is skipped, as pinnedKeys skips it; the current key still has to be readable.
  assert.equal(readHostKeys({ current: { publicKey: spki(current) }, next: { publicKey: 'AAAA' } }), [b64Decode(current.spkiNamedCurveBase64)]);
  assert.equal(readHostKeys({ current: { publicKey: spki(current) }, next: {} }), [b64Decode(current.spkiNamedCurveBase64)]);
  assert.throws(() => readHostKeys({ current: { publicKey: 'AAAA' }, next: { publicKey: spki(next) } }));
});

test('statement: a clock that gives no finite time is refused rather than turning check 5 off', async () => {
  const item = V.accepted[0];
  for (const time of [undefined, NaN, Infinity, '1790000000', null]) {
    const memory = new ClientStatementMemory();
    const error = await assert.rejects(verifyClientStatement({ ...optionsFor(item.client, memory), clock: () => time, header: item.header,
      body: bodyOf(item.body) }));
    assert.ok(error instanceof TypeError, `${String(time)}: ${error}`);
    assert.equal(memory.recall(item.client.configuredAudience, item.client.askedService, item.client.askedLanguage, item.reportedList), null, 'nothing remembered');
  }
});
