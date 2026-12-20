// Holds the key history codec, projection and reader (bam.js#36) to bam.protocol's key-history.json, and the reader to
// the cases bam.protocol's HttpAccountChainSourceShould covers. The repository is a scripted fetch.
import {
  KeyHistoryReader, KeyHistoryReaderOptions, LookupRefusal, MAXIMUM_FETCH_TIMEOUT, RepositoryLevel, b64Decode, decodeKeyHistory,
  encodeKeyHistory, keyHistoryAgrees, projectKeyHistory, utf8, verifyAccountKeyChain,
} from '../src/index.js';
import { assert, readVector, test } from './support/harness.js';

const vectors = await readVector('key-history.json');
const ACCOUNT = vectors.accountId;
const BASE = 'https://dev.keys.example/';
const START = Date.UTC(2026, 11, 19);
const MINUTE = 60000;
const documentAt = (headSeq) => vectors.documents.find((item) => item.headSeq === headSeq).documentJson;
const forked = () => vectors.forkedDocument.documentJson;
const devLevel = () => new RepositoryLevel({ level: 'dev', baseUri: BASE });
const decoded = (json) => decodeKeyHistory(utf8(json));

/** The refused "another account" document with its account id set to its own genesis key's, which makes it valid. */
function otherAccountDocument() {
  const document = JSON.parse(vectors.refusedDocuments.find((item) => item.name.startsWith('another account')).documentJson);
  document.accountId = document.keys[0].fingerprint;
  return JSON.stringify(document);
}

function envelopeBytes(json) {
  return JSON.parse(json).envelopes.reduce((sum, text) => sum + b64Decode(text).length, 0);
}

// ---------------------------------------------------------------------------------------------------------------
// A scripted repository

const json = (text, etag = null) => () => new Response(text, { status: 200, headers: etag ? { 'content-type': 'application/json', etag } : { 'content-type': 'application/json' } });
const bytes = (body) => () => new Response(body, { status: 200 });
const status = (code, headers = {}) => () => new Response(null, { status: code, headers });
const unreachable = () => null;

/** A body that sends eight bytes and then never finishes (stall) or breaks off as a dropped connection does. */
const broken = (stall) => () => new Response(new ReadableStream({
  start(controller) {
    controller.enqueue(utf8('{{{{{{{{'));
  },
  pull(controller) {
    if (stall) return new Promise(() => {});
    controller.error(new TypeError('The connection was reset.'));
    return undefined;
  },
}), { status: 200 });

/** Answers each request with the next scripted answer (the last one repeats) and records what was asked. */
function scripted(...answers) {
  const seen = [];
  let last = null;
  const fetch = async (url, init) => {
    seen.push({ url, ifNoneMatch: init.headers['If-None-Match'] ?? null, init });
    last = answers.length > 0 ? answers.shift() : last;
    const response = last?.();
    if (!response) throw new TypeError('fetch failed: the repository is unreachable.');
    return response;
  };
  return { fetch, seen };
}

/** A repository whose answers the test releases one by one, in any order, so lookups can overlap. */
function gated() {
  const pending = [];
  const fetch = (url, init) => new Promise((resolve) => pending.push({ url, init, resolve }));
  return { fetch, pending, answer: (index, make) => pending[index].resolve(make()) };
}

function clock() {
  const time = { now: START };
  time.read = () => time.now;
  return time;
}

function reader(fetch, time = clock(), options = {}) {
  return new KeyHistoryReader({ level: devLevel(), options, fetch, clock: time.read });
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

// ---------------------------------------------------------------------------------------------------------------
// Documents and the projection

test('key history: every vector document reads, verifies, projects and agrees, and round-trips', async () => {
  for (const item of vectors.documents) {
    const { document, error } = decoded(item.documentJson);
    assert.equal(error, undefined, item.name);
    const verification = await verifyAccountKeyChain(document.envelopes, { level: 'dev' });
    assert.equal(verification.verified, true, `${item.name}: ${verification.message}`);
    const projected = await projectKeyHistory(document.envelopes, verification.state);
    assert.equal(keyHistoryAgrees(document, projected), true, item.name);
    assert.equal(document.headSeq, item.headSeq, item.name);
    const again = decodeKeyHistory(encodeKeyHistory(projected));
    assert.equal(keyHistoryAgrees(again.document, projected), true, `${item.name}: round trip`);
    assert.equal(again.document.envelopes, projected.envelopes, `${item.name}: envelopes`);
  }
  assert.equal(vectors.documents.length, 5);
});

test('key history: the lines show retired, narrowed and compromised keys', async () => {
  const removal = (head, line) => decoded(documentAt(head)).document.keys[line].removal;
  assert.equal(decoded(documentAt(1)).document.keys.length, 4, 'a rotation lists both devices\' keys');
  assert.equal(removal(7, 0), { reason: 'retired', removedSeq: 7, compromisedSince: null });
  assert.equal(removal(8, 0), { reason: 'compromised', removedSeq: 7, compromisedSince: 1764460800 });
  assert.equal(removal(9, 4), { reason: 'compromised', removedSeq: 9, compromisedSince: 1764547200 });
  assert.equal(removal(9, 2), null);
  assert.equal(decoded(documentAt(9)).document.keys.map((line) => line.role), ['device', 'request', 'device', 'request', 'device', 'request']);
});

test('key history: projectKeyHistory refuses a state that is not the chain\'s', async () => {
  const { document } = decoded(documentAt(9));
  const { state } = await verifyAccountKeyChain(document.envelopes, { level: 'dev' });
  await assert.rejects(projectKeyHistory(document.envelopes.slice(0, 9), state));
  const swapped = [...document.envelopes.slice(0, 9), document.envelopes[8]];
  await assert.rejects(projectKeyHistory(swapped, state));
});

test('key history: every refused vector document is refused by a dev reader with its code', async () => {
  for (const item of vectors.refusedDocuments) {
    const body = item.documentBase64 ? b64Decode(item.documentBase64) : utf8(item.documentJson);
    const result = await reader(scripted(bytes(body)).fetch).lookup(ACCOUNT, 0);
    assert.equal([result.kind, result.code], ['refused', item.refusal], `${item.name}: ${result.message}`);
  }
  assert.equal(vectors.refusedDocuments.length, 23);
  assert.equal(vectors.refusedDocuments.filter((item) => item.documentBase64).length, 1);
});

test('key history: an Unverified refusal carries the chain\'s code and seq', async () => {
  const item = vectors.refusedDocuments.find((entry) => entry.name === 'an entry is left out');
  const result = await reader(scripted(json(item.documentJson)).fetch).lookup(ACCOUNT, 0);
  assert.equal([result.code, result.chainRefusal.code], [LookupRefusal.Unverified, 'SeqOutOfOrder']);
  assert.ok(result.message.includes(`seq ${result.chainRefusal.seq}`), result.message);
});

test('key history: the codec ignores unknown fields and refuses known ones twice, bad numbers and bad text', () => {
  const base = JSON.parse(documentAt(0));
  const text = JSON.stringify(base);
  const withField = (field) => text.replace('{"level"', `{${field},"level"`);
  assert.equal(decoded(withField('"note":"x","note":{"deep":[1,2.5e3,true,null]}')).error, undefined, 'unknown fields, even twice');
  assert.ok(decoded(withField('"level":"dev"')).error.includes('level twice'));
  // Depth: the document is one level; seven more inside an unknown field make eight, and one more is too deep.
  assert.equal(decoded(withField('"x":' + '['.repeat(7) + ']'.repeat(7))).error, undefined, 'eight levels');
  assert.ok(decoded(withField('"x":' + '['.repeat(8) + ']'.repeat(8))).error.includes('deeper'));
  assert.ok(decoded(withField('"x":"\\udc00"')).error.includes('valid text'), 'a lone surrogate anywhere');
  assert.equal(decoded(withField('"x":"\\ud83d\\udd11"')).error, undefined, 'a surrogate pair');
  for (const headSeq of ['1.0', '1e0', '-1', '"0"', 'null', '9223372036854775808']) {
    assert.ok(decoded(text.replace('"headSeq":0', `"headSeq":${headSeq}`)).error, `headSeq ${headSeq}`);
  }
  assert.equal(decoded(text.replace('"headSeq":0', '"headSeq":-0')).document.headSeq, 0, '-0 reads as 0, as in C#');
  assert.equal(decoded(text.replace('"headSeq":0', '"headSeq":9007199254740993')).document.headSeq, 9007199254740993n, 'past 2^53 as a bigint');
  for (const bad of ['\ufeff' + text, text.replace('"keys":[', '"keys":[,'), text.replace(/}$/, ',}'), text + ' x', text.replace('{', '{/*c*/'), "{'level':'dev'}", '']) {
    assert.ok(decoded(bad).error, JSON.stringify(bad.slice(0, 20)));
  }
  assert.ok(decodeKeyHistory(utf8(text), 1).document, 'one envelope under a limit of one');
  const two = { ...base, envelopes: [base.envelopes[0], base.envelopes[0]] };
  assert.ok(decodeKeyHistory(utf8(JSON.stringify(two)), 1).error.includes('1 to 1'), 'too many envelopes');
  const lines = { ...base, keys: [base.keys[0], base.keys[1], base.keys[0]] };
  assert.ok(decodeKeyHistory(utf8(JSON.stringify(lines)), 1).error.includes('at most 2'), 'keys at most twice the entries');
  const compromised = { ...base, keys: [{ ...base.keys[0], removal: { reason: 'compromised', removedSeq: 0, compromisedSince: null } }] };
  assert.ok(decoded(JSON.stringify(compromised)).error.includes('compromisedSince'));
  assert.ok(decoded(JSON.stringify({ ...base, envelopes: ['QQ'] })).error.includes('base64'), 'base64 needs its padding');
  assert.ok(decoded(JSON.stringify({ ...base, envelopes: [''] })).error, 'an empty envelope');
  assert.throws(() => decodeKeyHistory(text));
});

test('key history: the forked document is valid alone', async () => {
  const result = await reader(scripted(json(forked())).fetch).lookup(ACCOUNT, 0);
  assert.equal([result.kind, result.fromCache, result.state.headSeq], ['found', false, 7]);
});

// ---------------------------------------------------------------------------------------------------------------
// Levels and options

test('key history: a repository level and the reader options say what is wrong with them', () => {
  const problem = (fields) => new RepositoryLevel({ level: 'dev', baseUri: BASE, ...fields }).problem();
  assert.equal(problem({}), null);
  assert.equal(problem({ baseUri: 'http://localhost:5000/' }), null);
  assert.equal(problem({ baseUri: 'http://127.0.0.1:5000/keys/' }), null);
  assert.equal(problem({ baseUri: 'https://dev.keys.example/repo/', trustedReceiptDomains: ['startribe.io'] }), null);
  for (const fields of [{ baseUri: 'http://keys.example/' }, { baseUri: 'https://keys.example/repo' }, { baseUri: 'https://keys.example/?x=1' },
    { baseUri: 'https://keys.example/?' }, { baseUri: 'https://keys.example/#x' }, { baseUri: 'https://user@keys.example/' }, { baseUri: 'keys/' },
    { level: 'Dev' }, { level: undefined }, { trustedReceiptDomains: ['StarTribe.io'] }, { trustedReceiptDomains: 'startribe.io' }]) {
    assert.ok(problem(fields), JSON.stringify(fields));
  }
  assert.equal(devLevel().documentUri(ACCOUNT), BASE + 'keys/' + ACCOUNT);
  assert.equal(new RepositoryLevel({ level: 'dev', baseUri: 'https://k.example/repo/' }).documentUri(ACCOUNT), 'https://k.example/repo/keys/' + ACCOUNT);
  assert.throws(() => devLevel().documentUri('../admin'));
  assert.throws(() => devLevel().documentUri(ACCOUNT.toUpperCase()));

  const options = (fields) => new KeyHistoryReaderOptions(fields).problem();
  assert.equal(options({}), null);
  assert.equal(options({ maximumDocumentBytes: 1000, maximumCachedBytes: 750, fetchTimeout: MAXIMUM_FETCH_TIMEOUT }), null);
  for (const fields of [{ cacheFor: -1 }, { cacheFor: Number.NaN }, { fetchTimeout: 0 }, { fetchTimeout: MAXIMUM_FETCH_TIMEOUT + 1 }, { maximumCachedBytes: 0 },
    { maximumDocumentBytes: 1000, maximumCachedBytes: 749 }, { maximumEntries: 0 }, { maximumCachedAccounts: 0 }, { maximumDocumentBytes: 0.5 }]) {
    assert.ok(options(fields), JSON.stringify(fields));
  }
  assert.throws(() => new KeyHistoryReader({ level: new RepositoryLevel({ level: 'dev', baseUri: 'http://keys.example/' }), fetch: () => {} }));
  assert.throws(() => new KeyHistoryReader({ level: devLevel(), options: { fetchTimeout: 0 }, fetch: () => {} }));
  assert.throws(() => new KeyHistoryReader({ fetch: () => {} }));
});

test('key history reader: an account id that is not 64 hex digits never reaches a URL', async () => {
  const repository = scripted(json(documentAt(9)));
  const error = await assert.rejects(reader(repository.fetch).lookup('../admin', 0));
  assert.equal([error instanceof TypeError, repository.seen.length], [true, 0]);
});

// ---------------------------------------------------------------------------------------------------------------
// The reader, as HttpAccountChainSourceShould covers it

test('key history reader: fetches once, then serves from the cache', async () => {
  const repository = scripted(json(documentAt(9)));
  const source = reader(repository.fetch);
  const first = await source.lookup(ACCOUNT, 0);
  const second = await source.lookup(ACCOUNT, 9);
  assert.equal([first.kind, first.fromCache, first.state.headSeq, first.chain.length], ['found', false, 9, 10]);
  assert.equal([second.kind, second.fromCache], ['found', true]);
  assert.equal(repository.seen.length, 1);
  assert.equal(repository.seen[0].url, BASE + 'keys/' + ACCOUNT);
  assert.equal([repository.seen[0].init.method, repository.seen[0].init.headers.Accept, repository.seen[0].init.redirect], ['GET', 'application/json', 'manual']);
});

test('key history reader: fetches again when the cached chain does not reach the seq asked for', async () => {
  const repository = scripted(json(documentAt(7)), json(documentAt(9)));
  const source = reader(repository.fetch);
  assert.equal((await source.lookup(ACCOUNT, 0)).state.headSeq, 7);
  assert.equal((await source.lookup(ACCOUNT, 9)).chain.length, 10);
  assert.equal(repository.seen.length, 2);
});

test('key history reader: revalidates with the ETag, keeps the chain on a 304, and sees a later removal', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(7), '"h7"'), status(304), json(documentAt(9), '"h9"'));
  const source = reader(repository.fetch, time);
  const first = await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const revalidated = await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const later = await source.lookup(ACCOUNT, 0);
  const third = first.state.deviceListedAt(4).deviceFingerprint;
  assert.equal([revalidated.kind, revalidated.fromCache, revalidated.state.headSeq], ['found', true, 7]);
  assert.equal([repository.seen[0].ifNoneMatch, repository.seen[1].ifNoneMatch, repository.seen[2].ifNoneMatch], [null, '"h7"', '"h7"']);
  assert.equal(first.state.keyStatusAt(third).kind, 'current');
  const after = later.state.keyStatusAt(third);
  assert.equal([after.kind, after.reason, after.removedSeq], ['removed', 'compromised', 9]);
  assert.equal(repository.seen.length, 3);
  // The 304 renewed the cache entry: within cacheFor of it, nothing is asked.
  time.now += MINUTE;
  assert.equal((await source.lookup(ACCOUNT, 0)).fromCache, true);
  assert.equal(repository.seen.length, 3);
});

test('key history reader: treats a cache entry from a clock that moved back as stale', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9), '"h9"'), status(304));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now -= 10 * MINUTE;
  const after = await source.lookup(ACCOUNT, 0);
  assert.equal([after.kind, after.state.headSeq], ['found', 9]);
  assert.equal(repository.seen.length, 2);
  assert.equal(repository.seen[1].ifNoneMatch, '"h9"');
});

test('key history reader: answers a shorter chain with the cached one', async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(9)), json(documentAt(7))).fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const shorter = await source.lookup(ACCOUNT, 0);
  assert.equal([shorter.kind, shorter.fromCache, shorter.state.headSeq, shorter.chain.length], ['found', true, 9, 10]);
});

test('key history reader: refuses a chain that forks below the cached head as Rewound, and keeps the cache', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9)), json(forked()), unreachable);
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const fork = await source.lookup(ACCOUNT, 0);
  assert.equal([fork.kind, fork.code], ['refused', LookupRefusal.Rewound]);
  const kept = await source.lookup(ACCOUNT, 9);
  assert.equal([kept.kind, kept.fromCache, kept.state.headSeq], ['found', true, 9]);
  // And the reverse: a reader that verified the fork refuses head 9.
  const other = reader(scripted(json(forked()), json(documentAt(9))).fetch, time);
  await other.lookup(ACCOUNT, 0);
  const head9 = await other.lookup(ACCOUNT, 9);
  assert.equal([head9.kind, head9.code], ['refused', LookupRefusal.Rewound]);
});

test('key history reader: keeps the cached head when overlapping lookups are answered out of order', async () => {
  const time = clock();
  const repository = gated();
  const source = reader(repository.fetch, time);
  const seed = source.lookup(ACCOUNT, 0);
  await settle();
  repository.answer(0, json(documentAt(7), '"h7"'));
  await seed;
  time.now += 6 * MINUTE;
  const slow200 = source.lookup(ACCOUNT, 0);
  const slow304 = source.lookup(ACCOUNT, 0);
  const fast = source.lookup(ACCOUNT, 9);
  await settle();
  assert.equal(repository.pending.length, 4);
  repository.answer(3, json(documentAt(9), '"h9"'));
  const newer = await fast;
  repository.answer(1, json(documentAt(7), '"h7"'));
  repository.answer(2, status(304));
  const older200 = await slow200;
  const older304 = await slow304;
  const afterwards = await source.lookup(ACCOUNT, 0);
  assert.equal([newer.kind, newer.fromCache, newer.state.headSeq], ['found', false, 9]);
  assert.equal([older200.kind, older200.state.headSeq], ['found', 9], 'the late 200 with head 7 is answered with head 9');
  assert.equal([older304.kind, older304.state.headSeq], ['found', 9], 'the late 304 for head 7 is answered with head 9');
  assert.equal([afterwards.kind, afterwards.fromCache, afterwards.state.headSeq], ['found', true, 9]);
  assert.equal(repository.pending.length, 4);
});

test('key history reader: a stalled or broken body ends as unavailable, or falls back to the cached chain', async () => {
  const time = clock();
  const quick = { fetchTimeout: 300 };
  const started = Date.now();
  const stalled = await reader(scripted(broken(true)).fetch, time, quick).lookup(ACCOUNT, 0);
  const elapsed = Date.now() - started;
  assert.equal(stalled.kind, 'unavailable');
  assert.ok(stalled.message.includes('300 ms'), stalled.message);
  assert.ok(elapsed < 5000, `within the fetch timeout (${elapsed} ms)`);
  const reset = await reader(scripted(broken(false)).fetch, time, quick).lookup(ACCOUNT, 0);
  assert.equal(reset.kind, 'unavailable');
  const withCache = reader(scripted(json(documentAt(9)), broken(true)).fetch, time, quick);
  await withCache.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const fallback = await withCache.lookup(ACCOUNT, 9);
  assert.equal([fallback.kind, fallback.fromCache, fallback.state.headSeq], ['found', true, 9]);
  // A fetch that never answers at all is held to the same timeout.
  const silent = await reader(() => new Promise(() => {}), time, quick).lookup(ACCOUNT, 0);
  assert.equal(silent.kind, 'unavailable');
});

test('key history reader: falls back to the chain cached now, not the one the lookup started with', async () => {
  const time = clock();
  const repository = gated();
  const source = reader(repository.fetch, time);
  const seed = source.lookup(ACCOUNT, 0);
  await settle();
  repository.answer(0, json(documentAt(7)));
  await seed;
  time.now += 6 * MINUTE;
  const failing500 = source.lookup(ACCOUNT, 0);
  const failingReset = source.lookup(ACCOUNT, 0);
  const newer = source.lookup(ACCOUNT, 9);
  await settle();
  repository.answer(3, json(documentAt(9)));
  const stored = await newer;
  repository.answer(1, status(500));
  repository.answer(2, broken(false));
  const after500 = await failing500;
  const afterReset = await failingReset;
  assert.equal([stored.kind, stored.state.headSeq], ['found', 9]);
  assert.equal([after500.kind, after500.fromCache, after500.state.headSeq], ['found', true, 9]);
  assert.equal([afterReset.kind, afterReset.fromCache, afterReset.state.headSeq], ['found', true, 9]);
});

test('key history reader: fails closed offline with no cache', async () => {
  const offline = await reader(scripted(unreachable).fetch).lookup(ACCOUNT, 0);
  assert.equal(offline.kind, 'unavailable');
  const failing = await reader(scripted(status(503)).fetch).lookup(ACCOUNT, 0);
  assert.equal(failing.kind, 'unavailable');
  assert.ok(failing.message.includes('503'), failing.message);
  const notModified = await reader(scripted(status(304)).fetch).lookup(ACCOUNT, 0);
  assert.equal(notModified.kind, 'unavailable', 'a 304 with nothing cached');
});

test('key history reader: uses a stale cached chain offline only when it reaches the seq', async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(9)), unreachable).fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 60 * MINUTE;
  const reaching = await source.lookup(ACCOUNT, 9);
  const beyond = await source.lookup(ACCOUNT, 10);
  assert.equal([reaching.kind, reaching.fromCache], ['found', true]);
  assert.equal(beyond.kind, 'unavailable');
});

test('key history reader: a 404 is not found, but the cached head stays the anchor', async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(9)), status(404), json(forked()), json(documentAt(7))).fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const missing = await source.lookup(ACCOUNT, 0);
  const fork = await source.lookup(ACCOUNT, 0);
  const older = await source.lookup(ACCOUNT, 0);
  assert.equal(missing, { kind: 'notFound' });
  assert.equal([fork.kind, fork.code], ['refused', LookupRefusal.Rewound]);
  assert.equal([older.kind, older.state.headSeq], ['found', 9]);
});

test('key history reader: redirects are not followed', async () => {
  const time = clock();
  const repository = scripted(status(302, { location: 'https://elsewhere.example/keys/' + ACCOUNT }));
  const redirected = await reader(repository.fetch, time).lookup(ACCOUNT, 0);
  assert.equal(redirected.kind, 'unavailable');
  assert.ok(redirected.message.includes('302'), redirected.message);
  assert.equal([repository.seen.length, repository.seen[0].init.redirect], [1, 'manual']);
  // A browser answers redirect: 'manual' with an opaque response of status 0; it falls back the same way.
  const cached = reader(scripted(json(documentAt(9)), status(307), () => Response.error()).fetch, time);
  await cached.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  assert.equal((await cached.lookup(ACCOUNT, 9)).fromCache, true);
  assert.equal((await cached.lookup(ACCOUNT, 9)).fromCache, true);
});

test('key history reader: refuses a document over the size limit, declared or streamed', async () => {
  const declared = await reader(scripted(json(documentAt(9))).fetch, clock(), { maximumDocumentBytes: 100, maximumCachedBytes: 100 }).lookup(ACCOUNT, 0);
  assert.equal([declared.kind, declared.code], ['refused', LookupRefusal.TooLarge]);
  let pulled = false;
  const announced = () => new Response(new ReadableStream({
    pull() {
      pulled = true;
    },
  }, { highWaterMark: 0 }), { status: 200, headers: { 'content-length': '1001' } });
  const header = await reader(scripted(announced).fetch, clock(), { maximumDocumentBytes: 1000, maximumCachedBytes: 1000 }).lookup(ACCOUNT, 0);
  assert.equal([header.kind, header.code, pulled], ['refused', LookupRefusal.TooLarge, false], 'refused from Content-Length, unread');
  const chunks = () => new Response(new ReadableStream({
    pull(controller) {
      controller.enqueue(new Uint8Array(64));
    },
  }), { status: 200 });
  const streamed = await reader(scripted(chunks).fetch, clock(), { maximumDocumentBytes: 1000, maximumCachedBytes: 1000 }).lookup(ACCOUNT, 0);
  assert.equal([streamed.kind, streamed.code], ['refused', LookupRefusal.TooLarge]);
});

test('key history reader: evicts the oldest account when the byte budget is full', async () => {
  const time = clock();
  const second = JSON.parse(otherAccountDocument()).accountId;
  const firstDocument = documentAt(0);
  const secondDocument = otherAccountDocument();
  const maximumDocumentBytes = Math.max(utf8(firstDocument).length, utf8(secondDocument).length);
  const tight = new KeyHistoryReaderOptions({ maximumDocumentBytes, maximumCachedBytes: new KeyHistoryReaderOptions({ maximumDocumentBytes }).smallestCachedBytes });
  const [firstBytes, secondBytes] = [envelopeBytes(firstDocument), envelopeBytes(secondDocument)];
  assert.equal(tight.problem(), null);
  assert.ok(firstBytes <= tight.maximumCachedBytes && secondBytes <= tight.maximumCachedBytes && firstBytes + secondBytes > tight.maximumCachedBytes,
    'the smallest budget the options allow holds either chain but not both');
  const repository = scripted(json(firstDocument), json(secondDocument), json(firstDocument));
  const source = reader(repository.fetch, time, tight);
  assert.equal((await source.lookup(ACCOUNT, 0)).kind, 'found');
  time.now += 1000;
  assert.equal((await source.lookup(second, 0)).fromCache, false);
  const kept = await source.lookup(second, 0);
  const evicted = await source.lookup(ACCOUNT, 0);
  assert.equal([kept.kind, kept.fromCache], ['found', true]);
  assert.equal([evicted.kind, evicted.fromCache, repository.seen.length], ['found', false, 3]);
});

test('key history reader: evicts the oldest account when the account limit is reached', async () => {
  const time = clock();
  const second = JSON.parse(otherAccountDocument()).accountId;
  const repository = scripted(json(documentAt(9)), json(otherAccountDocument()), json(documentAt(9)));
  const source = reader(repository.fetch, time, { maximumCachedAccounts: 1 });
  await source.lookup(ACCOUNT, 0);
  time.now += 1000;
  await source.lookup(second, 0);
  const kept = await source.lookup(second, 0);
  const evicted = await source.lookup(ACCOUNT, 0);
  assert.equal([kept.kind, kept.fromCache], ['found', true]);
  assert.equal([evicted.kind, evicted.fromCache, evicted.state.headSeq, repository.seen.length], ['found', false, 9, 3]);
});

test('key history reader: the caller\'s abort propagates as an abort, apart from the reader\'s own timeout', async () => {
  const time = clock();
  const repository = gated();
  const source = reader(repository.fetch, time);
  const caller = new AbortController();
  const pending = source.lookup(ACCOUNT, 0, caller.signal);
  await settle();
  caller.abort();
  const error = await assert.rejects(pending);
  assert.equal(error.name, 'AbortError');
  assert.equal(repository.pending[0].init.signal.aborted, true, 'the fetch was told to stop');
  const before = new AbortController();
  before.abort(new Error('gone'));
  assert.equal((await assert.rejects(source.lookup(ACCOUNT, 0, before.signal))).message, 'gone');
  assert.equal(repository.pending.length, 1, 'nothing sent after an abort');
  // An abort during the body read propagates too, even with a cached chain to fall back to.
  const cachedSource = reader(scripted(json(documentAt(9)), broken(true)).fetch, time);
  await cachedSource.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const during = new AbortController();
  const reading = cachedSource.lookup(ACCOUNT, 9, during.signal);
  await settle();
  during.abort();
  assert.equal((await assert.rejects(reading)).name, 'AbortError');
});
