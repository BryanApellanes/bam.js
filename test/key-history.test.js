// Holds the key history codec, projection and reader (bam.js#36) to bam.protocol's key-history.json, and the reader to
// the cases bam.protocol's HttpAccountChainSourceShould covers, as bam.py's key history reader tests port them: the
// cache, shared fetches and remembered answers (bam.protocol#260, bam.js#38), staleness and the home domain
// (bam.protocol#249, bam.js#39). How the reader judges fetched chains (bam.protocol#273, bam.js#47) is in
// key-history-reader-push.test.js. The repository is a scripted fetch.
import {
  AccountKeyChainPush,
  KeyHistoryReader, KeyHistoryReaderOptions, LookupRefusal, MAXIMUM_FETCH_TIMEOUT, MAXIMUM_REPLAY_INTERVAL, RepositoryLevel,
  b64Decode, decodeKeyHistory, encodeKeyHistory, keyHistoryAgrees, projectKeyHistory, utf8, verifyAccountKeyChain,
} from '../src/index.js';
import { assert, test } from './support/harness.js';
import {
  ACCOUNT, BASE, HOME, HOUR, MINUTE, SECOND, START, broken, bytes, clock, devLevel, documentAt, envelopeBytes, forked, gated, homeLevel, json,
  otherAccountDocument, reader, readerWithHome, routed, scripted, settle, status, toHome, unreachable, vectors,
} from './support/repository.js';

const decoded = (text) => decodeKeyHistory(utf8(text));
const DEFAULTS = new KeyHistoryReaderOptions();
const REFETCH_AFTER = DEFAULTS.refetchAfter;
const NOT_FOUND_FOR = DEFAULTS.notFoundFor;
const ONE_HOUR_STALE = { maximumStaleFor: HOUR };

/** A found result, with the head seq and fromCache asked for (either may be left out). */
function isFound(result, headSeq, fromCache) {
  return result?.kind === 'found' && (headSeq === undefined || result.state.headSeq === headSeq) && (fromCache === undefined || result.fromCache === fromCache);
}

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
  assert.equal(options({ refetchAfter: 0, notFoundFor: 0 }), null);
  assert.equal(options({ refetchAfter: MAXIMUM_REPLAY_INTERVAL, notFoundFor: MAXIMUM_REPLAY_INTERVAL }), null);
  for (const fields of [{ cacheFor: -1 }, { cacheFor: Number.NaN }, { fetchTimeout: 0 }, { fetchTimeout: MAXIMUM_FETCH_TIMEOUT + 1 }, { maximumCachedBytes: 0 },
    { maximumDocumentBytes: 1000, maximumCachedBytes: 749 }, { maximumEntries: 0 }, { maximumCachedAccounts: 0 }, { maximumDocumentBytes: 0.5 },
    { fetchTimeout: Number.NaN }, { maximumEntries: true }, { refetchAfter: -1 }, { refetchAfter: MAXIMUM_REPLAY_INTERVAL + 1 }, { notFoundFor: -1 },
    { notFoundFor: MAXIMUM_REPLAY_INTERVAL + 1 }, { refetchAfter: Number.NaN }, { notFoundFor: true }, { relyingParties: 'whoiam.is' }]) {
    assert.ok(options(fields), JSON.stringify(fields));
  }
  assert.throws(() => new KeyHistoryReader({ level: new RepositoryLevel({ level: 'dev', baseUri: 'http://keys.example/' }), fetch: () => {} }));
  assert.throws(() => new KeyHistoryReader({ level: devLevel(), options: { fetchTimeout: 0 }, fetch: () => {} }));
  assert.throws(() => new KeyHistoryReader({ fetch: () => {} }));
  assert.ok(assert.throws(() => new KeyHistoryReader({ level: devLevel(), logger: {} })) instanceof TypeError);
});

test('key history: the staleness limit is positive or null, and never shorter than cacheFor', () => {
  const options = (fields) => new KeyHistoryReaderOptions(fields).problem();
  for (const maximumStaleFor of [0, -1, Number.NaN, true, '1']) assert.ok(options({ maximumStaleFor }), String(maximumStaleFor));
  assert.equal(options({ maximumStaleFor: null }), null);
  assert.equal(new KeyHistoryReaderOptions().maximumStaleFor, 24 * HOUR);
  assert.equal(new KeyHistoryReaderOptions({ maximumStaleFor: null }).maximumStaleFor, null, 'null is no bound, not the default');
  assert.equal([DEFAULTS.refetchAfter, DEFAULTS.notFoundFor, DEFAULTS.relyingParties], [15 * SECOND, MINUTE, null]);
  assert.ok(options({ cacheFor: 2 * HOUR, maximumStaleFor: HOUR }));
  assert.equal(options({ cacheFor: HOUR, maximumStaleFor: HOUR }), null);
  assert.equal(options({ cacheFor: 72 * HOUR, maximumStaleFor: null }), null);
});

test('key history reader: refuses a home domain it cannot use', () => {
  const dev = devLevel();
  for (const bad of [new RepositoryLevel({ level: 'prod', baseUri: HOME }), new RepositoryLevel({ level: 'dev', baseUri: dev.baseUri }),
    new RepositoryLevel({ level: 'dev', baseUri: 'http://whoiam.example/' }), HOME]) {
    const error = assert.throws(() => new KeyHistoryReader({ level: dev, homeDomain: bad }), JSON.stringify(bad));
    assert.ok(error instanceof TypeError, error.message);
  }
  assert.equal(new KeyHistoryReader({ level: dev, homeDomain: homeLevel() }).homeDomain.baseUri, HOME);
  assert.equal(new KeyHistoryReader({ level: dev }).homeDomain, null);
});

test('key history reader: an account id that is not 64 hex digits never reaches a URL', async () => {
  const repository = scripted(json(documentAt(9)));
  const error = await assert.rejects(reader(repository.fetch).lookup('../admin', 0));
  assert.equal([error instanceof TypeError, repository.seen.length], [true, 0]);
});

// ---------------------------------------------------------------------------------------------------------------
// The cache

test('key history reader: fetches once, then serves from the cache', async () => {
  const repository = scripted(json(documentAt(9)));
  const source = reader(repository.fetch);
  const first = await source.lookup(ACCOUNT, 0);
  const second = await source.lookup(ACCOUNT, 9);
  assert.equal([first.kind, first.fromCache, first.state.headSeq, first.chain.length, first.fetchedAt], ['found', false, 9, 10, START]);
  assert.equal([second.kind, second.fromCache, second.fetchedAt], ['found', true, START]);
  assert.equal(repository.seen.length, 1);
  assert.equal(repository.seen[0].url, BASE + 'keys/' + ACCOUNT);
  assert.equal([repository.seen[0].init.method, repository.seen[0].init.headers.Accept, repository.seen[0].init.redirect], ['GET', 'application/json', 'manual']);
  assert.equal(repository.seen[0].ifNoneMatch, null);
});

test('key history reader: fetches again when the cached chain does not reach the seq asked for', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(7)), json(documentAt(9)));
  const source = reader(repository.fetch, time);
  assert.equal((await source.lookup(ACCOUNT, 0)).state.headSeq, 7);
  time.now += REFETCH_AFTER;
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

test('key history reader: keeps no ETag that is not an entity tag', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9), 'h9'), json(documentAt(9), 'W/"h9"'), status(304));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  await source.lookup(ACCOUNT, 0);
  assert.equal(repository.seen.map((seen) => seen.ifNoneMatch), [null, null, 'W/"h9"']);
});

test('key history reader: keeps a fresh entry fresh when the wall clock steps back, and no longer (bam.protocol#283)', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9), '"h9"'), status(304));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now -= 48 * 60 * MINUTE;
  const back = await source.lookup(ACCOUNT, 0);
  assert.equal([back.kind, back.fromCache, repository.seen.length], ['found', true, 1], 'a step back does not end cacheFor');
  time.advance(new KeyHistoryReaderOptions().cacheFor);
  const later = await source.lookup(ACCOUNT, 0);
  assert.equal([later.kind, repository.seen.length], ['found', 2], 'nor does it stretch it: the repository was asked');
});

test('key history reader: reports fetchedAt on the wall clock, on a fetch and on a cache hit (bam.protocol#283)', async () => {
  const time = clock();
  time.forward = 1234;
  const source = reader(scripted(json(documentAt(9))).fetch, time);
  const fetchedNow = await source.lookup(ACCOUNT, 9);
  const confirmedAt = time.now;
  time.advance(SECOND);
  const cached = await source.lookup(ACCOUNT, 9);
  assert.equal([fetchedNow.fetchedAt, cached.fromCache, cached.fetchedAt], [confirmedAt, true, confirmedAt]);
});

test('key history reader: treats a cache entry as stale when the forward clock reads earlier (bam.protocol#280)', async () => {
  // An injected monotonic clock that reads earlier (performance.now never does) leaves the entry's age unknown.
  const time = clock();
  const repository = scripted(json(documentAt(9), '"h9"'), status(304));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.forward -= 10 * MINUTE;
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
  assert.ok(fork.message.includes('forks'), fork.message);
  // The cached head 9 is still there: with the repository gone, it answers once the refusal is no longer replayed.
  time.now += REFETCH_AFTER;
  const kept = await source.lookup(ACCOUNT, 9);
  assert.equal([kept.kind, kept.fromCache, kept.state.headSeq], ['found', true, 9]);
  // And the reverse: a reader that verified the fork refuses head 9.
  const other = reader(scripted(json(forked()), json(documentAt(9))).fetch, time);
  await other.lookup(ACCOUNT, 0);
  time.now += REFETCH_AFTER;
  const head9 = await other.lookup(ACCOUNT, 9);
  assert.equal([head9.kind, head9.code], ['refused', LookupRefusal.Rewound]);
});

test('key history reader: a 404 is not found, but the cached head stays the anchor', async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(9)), status(404), json(forked()), json(documentAt(7))).fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const missing = await source.lookup(ACCOUNT, 0);
  time.now += NOT_FOUND_FOR;
  const fork = await source.lookup(ACCOUNT, 0);
  time.now += REFETCH_AFTER;
  const older = await source.lookup(ACCOUNT, 0);
  assert.equal(missing, { kind: 'notFound' });
  assert.equal([fork.kind, fork.code], ['refused', LookupRefusal.Rewound]);
  assert.equal([older.kind, older.state.headSeq], ['found', 9]);
});

test('key history reader: a 304 with nothing cached is unavailable', async () => {
  assert.equal((await reader(scripted(status(304)).fetch).lookup(ACCOUNT, 0)).kind, 'unavailable');
});

// ---------------------------------------------------------------------------------------------------------------
// Shared fetches (bam.protocol#260)

test("key history reader: a caller's write into a found state's key bytes never reaches the next lookup (bam.js#49)", async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(9))).fetch, time);
  const first = await source.lookup(ACCOUNT, 0);
  assert.ok(isFound(first, 9));
  const [fingerprint, device] = [...first.state.devices][0];
  const original = new Uint8Array(device.key.deviceSpki);
  device.key.deviceSpki.fill(0);
  device.key.requestSpki.fill(0);
  first.state.deviceListedAt(0).deviceSpki.fill(0);
  const hit = await source.lookup(ACCOUNT, 0);
  assert.ok(isFound(hit, 9) && hit.fromCache, JSON.stringify(hit.kind));
  assert.equal(hit.state.devices.get(fingerprint).key.deviceSpki, original);
  assert.ok(hit.state.devices.get(fingerprint).key.requestSpki.some((byte) => byte !== 0));
  assert.ok(hit.state.deviceListedAt(0).deviceSpki.some((byte) => byte !== 0));
});

test("key history reader: a caller can't write into a joined or replayed refusal, chainRefusal included (bam.js#49 review)", async () => {
  const item = vectors.refusedDocuments.find((entry) => entry.name === 'an entry is left out');
  const repository = gated();
  const source = reader(repository.fetch, clock());
  const asking = source.lookup(ACCOUNT, 0);
  const joining = source.lookup(ACCOUNT, 0);
  await settle();
  repository.answer(0, json(item.documentJson));
  const [asked, joined] = [await asking, await joining];
  const replayed = await source.lookup(ACCOUNT, 0);
  assert.equal(repository.pending.length, 1, 'the refusal was replayed, not fetched again');
  assert.equal(asked.code, LookupRefusal.Unverified, JSON.stringify(asked));
  for (const result of [asked, joined, replayed]) {
    assert.throws(() => { result.kind = 'found'; }, TypeError);
    assert.throws(() => { result.message = 'edited by caller'; }, TypeError);
    assert.throws(() => { result.chainRefusal.code = 'edited'; }, TypeError);
  }
  const after = await source.lookup(ACCOUNT, 0);
  assert.equal([after.kind, after.code, after.chainRefusal.code], ['refused', LookupRefusal.Unverified, 'SeqOutOfOrder']);
  assert.ok(!after.message.includes('edited'), after.message);
});

test("key history reader: a replayed 404 can't be turned into a found answer (bam.js#49 review)", async () => {
  const source = reader(scripted(status(404)).fetch, clock());
  const first = await source.lookup(ACCOUNT, 0);
  assert.equal(first.kind, 'notFound');
  assert.throws(() => { first.kind = 'found'; }, TypeError);
  const replayed = await source.lookup(ACCOUNT, 0);
  assert.equal(replayed.kind, 'notFound');
});

test("account key state: a caller can't add or replace a member on a shared state (bam.js#49 review)", async () => {
  const source = reader(scripted(json(documentAt(9))).fetch, clock());
  const first = await source.lookup(ACCOUNT, 0);
  assert.throws(() => { first.state.keyStatusAt = () => ({ kind: 'current' }); }, TypeError);
  assert.throws(() => { first.state.extra = 1; }, TypeError);
  const hit = await source.lookup(ACCOUNT, 0);
  assert.equal(hit.state.keyStatusAt('0'.repeat(64)).kind, 'unknown');
});

test('key history reader: lookups that join one fetch each get their own result (bam.js#49)', async () => {
  const repository = gated();
  const source = reader(repository.fetch, clock());
  const asking = source.lookup(ACCOUNT, 0);
  const joining = source.lookup(ACCOUNT, 0);
  await settle();
  assert.equal(repository.pending.length, 1);
  repository.answer(0, json(documentAt(9)));
  const [asked, joined] = [await asking, await joining];
  assert.ok(isFound(asked, 9) && isFound(joined, 9));
  assert.ok(asked !== joined, 'one result object shared by both lookups');
  assert.ok(asked.chain[0] !== joined.chain[0], 'one envelope shared by both lookups');
});

/** A reader whose cached head 7 is six minutes old, on a gated repository that has answered once. */
async function seeded(etag = null) {
  const time = clock();
  const repository = gated();
  const source = reader(repository.fetch, time);
  const seed = source.lookup(ACCOUNT, 0);
  await settle();
  repository.answer(0, json(documentAt(7), etag));
  assert.ok(isFound(await seed, 7));
  time.now += 6 * MINUTE;
  return { time, repository, source };
}

test('key history reader: concurrent lookups for one account share one request', async () => {
  const { repository, source } = await seeded('"h7"');
  const asking = source.lookup(ACCOUNT, 0);
  const joining = source.lookup(ACCOUNT, 0);
  const joiningFor9 = source.lookup(ACCOUNT, 9);
  await settle();
  assert.equal(repository.pending.length, 2);
  repository.answer(1, json(documentAt(9), '"h9"'));
  const [asked, joined, joinedFor9] = [await asking, await joining, await joiningFor9];
  const afterwards = await source.lookup(ACCOUNT, 0);
  assert.ok(isFound(asked, 9, false), JSON.stringify(asked.kind));
  assert.ok(isFound(joined, 9));
  assert.ok(isFound(joinedFor9, 9));
  assert.ok(isFound(afterwards, 9, true));
  assert.equal(repository.pending.length, 2);
});

test('key history reader: each lookup falls back for its own seq when a shared fetch fails', async () => {
  const { repository, source } = await seeded();
  const reaching = source.lookup(ACCOUNT, 7);
  const beyond = source.lookup(ACCOUNT, 9);
  await settle();
  repository.answer(1, status(500));
  const [reached, past] = [await reaching, await beyond];
  const replayed = await source.lookup(ACCOUNT, 9);
  assert.ok(isFound(reached, 7, true));
  assert.equal([past.kind, replayed.kind], ['unavailable', 'unavailable']);
  assert.ok(past.message.includes('500'), past.message);
  assert.equal(repository.pending.length, 2);
});

test('key history reader: a clock that throws as the answer is timed fails the shared fetch, and the next lookup asks again (bam.py#39)', async () => {
  const time = clock();
  let throwNext = null;
  const readForward = () => {
    const error = throwNext;
    throwNext = null;
    if (error) throw error;
    return time.forward;
  };
  const repository = gated();
  const source = reader(repository.fetch, time, {}, { monotonicClock: readForward });
  const first = source.lookup(ACCOUNT, 0);
  await settle();
  const second = source.lookup(ACCOUNT, 0);
  await settle();
  // Nothing reads the clock between the request and the answer's time, so the next reading is that one.
  throwNext = new Error('the clock broke');
  repository.answer(0, json(documentAt(9)));
  await assert.rejects(first, /the clock broke/);
  await assert.rejects(second, /the clock broke/);
  // The fetch cached the verified chain before the clock threw, so ask past its head: a lookup that still joined the
  // failed fetch's slot would reject with the same error instead of asking.
  const third = source.lookup(ACCOUNT, 10);
  await settle();
  assert.equal(repository.pending.length, 2, 'the next lookup asked again');
  repository.answer(1, json(documentAt(9)));
  assert.ok((await third).kind, 'the next lookup settles with an answer');
});

test('key history reader: an unexpected failure reaches every lookup sharing the fetch, and the next lookup asks again', async () => {
  let failing = true;
  const real = new AccountKeyChainPush({ level: 'dev', maximumEntries: 1024 });
  const push = {
    async judge(accepted, pushed) {
      if (failing) {
        failing = false;
        throw new Error('the judge broke');
      }
      return real.judge(accepted, pushed);
    },
  };
  const time = clock();
  const repository = scripted(json(documentAt(7)), json(documentAt(9)));
  const source = new KeyHistoryReader({ level: devLevel(), fetch: repository.fetch, clock: time.read, monotonicClock: time.readForward, push });
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const first = source.lookup(ACCOUNT, 0);
  const second = source.lookup(ACCOUNT, 9);
  assert.equal((await assert.rejects(first)).message, 'the judge broke');
  assert.equal((await assert.rejects(second)).message, 'the judge broke');
  // The slot was cleared and nothing remembered, so the next lookup asks.
  const third = await source.lookup(ACCOUNT, 9);
  assert.ok(isFound(third, 9, false));
  assert.equal(repository.seen.length, 3);
});

test("key history reader: the caller's abort propagates as an abort, apart from the reader's own timeout", async () => {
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

test('key history reader: one caller aborting leaves a shared fetch going for the others', async () => {
  const repository = gated();
  const source = reader(repository.fetch);
  const leaving = new AbortController();
  const left = source.lookup(ACCOUNT, 0, leaving.signal);
  const staying = new AbortController();
  const stays = source.lookup(ACCOUNT, 0, staying.signal);
  const plain = source.lookup(ACCOUNT, 0);
  await settle();
  leaving.abort();
  assert.equal((await assert.rejects(left)).name, 'AbortError');
  assert.equal(repository.pending[0].init.signal.aborted, false, 'the fetch goes on');
  repository.answer(0, json(documentAt(9)));
  assert.ok(isFound(await stays, 9, false));
  assert.ok(isFound(await plain, 9, false));
  assert.equal(repository.pending.length, 1);
});

// ---------------------------------------------------------------------------------------------------------------
// Remembered answers (bam.protocol#260)

test('key history reader: answers a seq past the head from the cache until refetchAfter', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(7)));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  const withinInterval = [];
  for (let i = 0; i < 50; i++) {
    withinInterval.push(await source.lookup(ACCOUNT, 9));
    time.now += 250;
  }
  const requestsWithin = repository.seen.length;
  time.now += 3 * SECOND;
  for (let i = 0; i < 50; i++) await source.lookup(ACCOUNT, 9);
  assert.ok(withinInterval.every((result) => isFound(result, 7, true)));
  assert.equal(requestsWithin, 1);
  assert.equal(repository.seen.length, 2);
});

test('key history reader: never replays a chain that reaches the seq past cacheFor', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(7)), json(documentAt(9)));
  const source = reader(repository.fetch, time, { cacheFor: 5 * SECOND });
  await source.lookup(ACCOUNT, 0);
  time.now += 10 * SECOND;
  const later = await source.lookup(ACCOUNT, 4);
  const uncachedRepository = scripted(json(documentAt(9)));
  const uncached = reader(uncachedRepository.fetch, time, { cacheFor: 0 });
  await uncached.lookup(ACCOUNT, 0);
  await uncached.lookup(ACCOUNT, 0);
  assert.ok(isFound(later, 9, false));
  assert.equal(repository.seen.length, 2);
  assert.equal(uncachedRepository.seen.length, 2);
});

test('key history reader: keeps the replay to its interval when the wall clock steps back (bam.protocol#283)', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(7)), json(documentAt(7)));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now -= 60 * MINUTE;
  await source.lookup(ACCOUNT, 9);
  assert.equal(repository.seen.length, 1, "the step back didn't end the replay");
  time.advance(REFETCH_AFTER);
  await source.lookup(ACCOUNT, 9);
  assert.equal(repository.seen.length, 2, 'nor stretch it');
});

test('key history reader: asks again, rather than replaying for ever, when a clock reads NaN (bam.js#53)', async () => {
  for (const reading of ['forward', 'now']) {
    const time = clock();
    const repository = scripted(status(404), json(documentAt(9)));
    const source = reader(repository.fetch, time);
    const missing = await source.lookup(ACCOUNT, 0);
    time[reading] = Number.NaN;
    const after = await source.lookup(ACCOUNT, 0);
    assert.equal([reading, missing.kind, after.kind, repository.seen.length], [reading, 'notFound', 'found', 2]);
  }
});

test('key history reader: treats a cached chain as stale, not fresh, when a clock reads NaN (bam.js#53)', async () => {
  for (const reading of ['forward', 'now']) {
    const time = clock();
    const repository = scripted(json(documentAt(9), '"h9"'), status(304));
    const source = reader(repository.fetch, time);
    await source.lookup(ACCOUNT, 0);
    time[reading] = Number.NaN;
    await source.lookup(ACCOUNT, 0);
    assert.equal([reading, repository.seen.length], [reading, 2]);
  }
});

test('key history reader: ends the replay when the forward clock reads earlier (bam.protocol#280)', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(7)));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  await source.lookup(ACCOUNT, 9);
  const beforeStep = repository.seen.length;
  time.forward -= 1;
  await source.lookup(ACCOUNT, 9);
  assert.equal([beforeStep, repository.seen.length], [1, 2]);
});

test('key history reader: replays a refusal until refetchAfter', async () => {
  const time = clock();
  const repository = scripted(json(otherAccountDocument()), json(documentAt(9)));
  const source = reader(repository.fetch, time);
  const first = await source.lookup(ACCOUNT, 0);
  const replayed = await source.lookup(ACCOUNT, 0);
  const requestsWithin = repository.seen.length;
  time.now += REFETCH_AFTER;
  const later = await source.lookup(ACCOUNT, 0);
  assert.equal([first.code, replayed.code], [LookupRefusal.WrongAccount, LookupRefusal.WrongAccount]);
  assert.equal(requestsWithin, 1);
  assert.ok(isFound(later, 9, false));
  assert.equal(repository.seen.length, 2);
});

test('key history reader: replays an unavailable answer with the cached chain only when it reaches the seq', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9)), unreachable);
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const asked = await source.lookup(ACCOUNT, 9);
  const replayed = await source.lookup(ACCOUNT, 9);
  const beyond = await source.lookup(ACCOUNT, 10);
  assert.ok(isFound(asked, 9, true));
  assert.ok(isFound(replayed, 9, true));
  assert.equal(beyond.kind, 'unavailable');
  assert.equal(repository.seen.length, 2);
});

test('key history reader: asks every time when the intervals are zero', async () => {
  const time = clock();
  const chains = scripted(json(documentAt(7)));
  const noReplay = reader(chains.fetch, time, { refetchAfter: 0 });
  await noReplay.lookup(ACCOUNT, 0);
  for (let i = 0; i < 3; i++) await noReplay.lookup(ACCOUNT, 9);
  const missing = scripted(status(404));
  const noNegative = reader(missing.fetch, time, { notFoundFor: 0 });
  for (let i = 0; i < 3; i++) await noNegative.lookup(ACCOUNT, 0);
  assert.equal([chains.seen.length, missing.seen.length], [4, 3]);
});

test('key history reader: remembers a 404 for notFoundFor', async () => {
  const time = clock();
  const repository = scripted(status(404), json(documentAt(9)));
  const source = reader(repository.fetch, time);
  let allMissing = true;
  for (let i = 0; i < 50; i++) {
    allMissing &&= (await source.lookup(ACCOUNT, 0)).kind === 'notFound';
    time.now += SECOND;
  }
  const requestsWithin = repository.seen.length;
  time.now += 10 * SECOND;
  const created = await source.lookup(ACCOUNT, 0);
  assert.equal([allMissing, requestsWithin], [true, 1]);
  assert.ok(isFound(created, 9, false));
  assert.equal(repository.seen.length, 2);
});

test('key history reader: keeps the remembered answers bounded', async () => {
  const repository = scripted(status(404));
  const source = reader(repository.fetch, clock(), { maximumCachedAccounts: 2 });
  const accounts = ['a'.repeat(64), 'b'.repeat(64), 'c'.repeat(64)];
  for (const account of accounts) await source.lookup(account, 0);
  const afterThree = repository.seen.length;
  await source.lookup(accounts[2], 0);
  const afterNewest = repository.seen.length;
  await source.lookup(accounts[0], 0);
  assert.equal([afterThree, afterNewest, repository.seen.length], [3, 3, 4]);
});

// ---------------------------------------------------------------------------------------------------------------
// Offline

test('key history reader: a stalled or broken body ends as unavailable, or falls back to the cached chain', async () => {
  const time = clock();
  const quick = { fetchTimeout: 300 };
  const started = Date.now();
  const stalled = await reader(scripted(broken(true)).fetch, time, quick).lookup(ACCOUNT, 0);
  const elapsed = Date.now() - started;
  assert.equal(stalled.kind, 'unavailable');
  assert.ok(stalled.message.includes("didn't answer within 300 ms"), stalled.message);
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

test('key history reader: fails closed offline with no cache', async () => {
  const offline = await reader(scripted(unreachable).fetch).lookup(ACCOUNT, 0);
  assert.equal(offline.kind, 'unavailable');
  const failing = await reader(scripted(status(503)).fetch).lookup(ACCOUNT, 0);
  assert.equal(failing.kind, 'unavailable');
  assert.ok(failing.message.includes('503'), failing.message);
  for (const code of [301, 302, 307, 308]) {
    const redirected = await reader(scripted(status(code, { location: 'https://elsewhere.example/keys/x' })).fetch).lookup(ACCOUNT, 0);
    assert.equal(redirected.kind, 'unavailable', String(code));
  }
});

test('key history reader: uses a cached chain offline only when it reaches the seq', async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(9)), unreachable).fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 60 * MINUTE;
  const reaching = await source.lookup(ACCOUNT, 9);
  const beyond = await source.lookup(ACCOUNT, 10);
  assert.equal([reaching.kind, reaching.fromCache], ['found', true]);
  assert.equal(beyond.kind, 'unavailable');
});

test('key history reader: redirects are not followed', async () => {
  const time = clock();
  const repository = scripted(status(302, { location: 'https://elsewhere.example/keys/' + ACCOUNT }));
  const redirected = await reader(repository.fetch, time).lookup(ACCOUNT, 0);
  assert.equal(redirected.kind, 'unavailable');
  assert.ok(redirected.message.includes('302'), redirected.message);
  assert.equal([repository.seen.length, repository.seen[0].init.redirect], [1, 'manual']);
  // A browser answers redirect: 'manual' with an opaque response of status 0; it falls back the same way.
  const cachedRepository = scripted(json(documentAt(9)), status(307), () => Response.error());
  const cached = reader(cachedRepository.fetch, time);
  await cached.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  assert.equal((await cached.lookup(ACCOUNT, 9)).fromCache, true);
  time.now += REFETCH_AFTER;
  assert.equal((await cached.lookup(ACCOUNT, 9)).fromCache, true);
  assert.equal(cachedRepository.seen.length, 3);
});

// ---------------------------------------------------------------------------------------------------------------
// Staleness (bam.protocol#249)

test('key history reader: stops using a stale chain past maximumStaleFor', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9)), unreachable);
  const bounded = reader(repository.fetch, time, ONE_HOUR_STALE);
  const unbounded = reader(scripted(json(documentAt(9)), unreachable).fetch, time, { maximumStaleFor: null });
  await bounded.lookup(ACCOUNT, 0);
  await unbounded.lookup(ACCOUNT, 0);
  time.now += 59 * MINUTE + 50 * SECOND;
  const withinLimit = await bounded.lookup(ACCOUNT, 9);
  const requestsBeforeReplay = repository.seen.length;
  time.now += 11 * SECOND;
  const replayedPast = await bounded.lookup(ACCOUNT, 9);
  const replayAsked = repository.seen.length !== requestsBeforeReplay;
  time.now += REFETCH_AFTER;
  const fetchedPast = await bounded.lookup(ACCOUNT, 9);
  time.now += 10 * 24 * HOUR;
  const noBound = await unbounded.lookup(ACCOUNT, 9);
  assert.ok(isFound(withinLimit, 9, true));
  assert.equal(replayedPast.kind, 'unavailable');
  assert.ok(replayedPast.message.includes('maximumStaleFor'), replayedPast.message);
  assert.equal(replayAsked, false);
  assert.equal(fetchedPast.kind, 'unavailable');
  assert.ok(fetchedPast.message.includes('maximumStaleFor'), fetchedPast.message);
  assert.ok(isFound(noBound, undefined, true));
});

test('key history reader: says when a repository last confirmed the chain', async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(7), '"h7"'), status(304), json(documentAt(0)), unreachable).fetch, time);
  const fetchedAt = (await source.lookup(ACCOUNT, 0)).fetchedAt;
  time.now += MINUTE;
  const cacheHit = (await source.lookup(ACCOUNT, 0)).fetchedAt;
  time.now += 5 * MINUTE;
  const revalidatedAt = time.now;
  const revalidated = (await source.lookup(ACCOUNT, 0)).fetchedAt;
  time.now += 6 * MINUTE;
  const shorter = (await source.lookup(ACCOUNT, 0)).fetchedAt;
  time.now += 6 * MINUTE;
  const fellBack = await source.lookup(ACCOUNT, 0);
  assert.equal([fetchedAt, cacheHit, revalidated], [START, START, revalidatedAt]);
  // A shorter chain didn't confirm the cached one, so the time stays.
  assert.equal(shorter, revalidatedAt);
  assert.ok(isFound(fellBack, 7, true));
  assert.equal(fellBack.fetchedAt, revalidatedAt);
});

test('key history reader: holds an older chain from either source to maximumStaleFor', async () => {
  const homeTime = clock();
  let repositoryUp = true;
  const viaHome = routed((url) => (toHome(url) ? json(documentAt(7)) : repositoryUp ? json(documentAt(9)) : null));
  const withHome = readerWithHome(viaHome.fetch, homeTime, ONE_HOUR_STALE);
  await withHome.lookup(ACCOUNT, 0);
  repositoryUp = false;
  homeTime.now += 30 * MINUTE;
  const homeWithin = await withHome.lookup(ACCOUNT, 9);
  homeTime.now += 31 * MINUTE;
  const homePast = await withHome.lookup(ACCOUNT, 9);

  const repositoryTime = clock();
  const repositoryOnly = reader(scripted(json(documentAt(9)), json(documentAt(7))).fetch, repositoryTime, ONE_HOUR_STALE);
  await repositoryOnly.lookup(ACCOUNT, 0);
  repositoryTime.now += 30 * MINUTE;
  const repositoryWithin = await repositoryOnly.lookup(ACCOUNT, 9);
  repositoryTime.now += 31 * MINUTE;
  const repositoryPast = await repositoryOnly.lookup(ACCOUNT, 9);

  assert.ok(isFound(homeWithin, 9));
  assert.equal(homeWithin.fetchedAt, START);
  assert.equal(homePast.kind, 'unavailable');
  assert.ok(homePast.message.includes('older chain') && homePast.message.includes('maximumStaleFor'), homePast.message);
  assert.ok(isFound(repositoryWithin, 9));
  assert.equal(repositoryWithin.fetchedAt, START);
  assert.equal(repositoryPast.kind, 'unavailable');
  assert.ok(repositoryPast.message.includes('older chain'), repositoryPast.message);
});

// ---------------------------------------------------------------------------------------------------------------
// The home domain (bam.protocol#249)

test('key history reader: asks the home domain when the repository is down', async () => {
  const time = clock();
  const down = routed((url) => (toHome(url) ? json(documentAt(9), '"home9"') : null));
  const viaHome = await readerWithHome(down.fetch, time).lookup(ACCOUNT, 9);
  const failing = routed((url) => (toHome(url) ? json(documentAt(9)) : status(503)));
  const after503 = await readerWithHome(failing.fetch, time).lookup(ACCOUNT, 9);
  const missing = routed((url) => (toHome(url) ? json(documentAt(9)) : status(404)));
  const after404 = await readerWithHome(missing.fetch, time).lookup(ACCOUNT, 9);
  assert.ok(isFound(viaHome, 9, false));
  assert.equal(viaHome.fetchedAt, time.now);
  assert.equal(down.seen.map((seen) => seen.url), [BASE + 'keys/' + ACCOUNT, HOME + 'keys/' + ACCOUNT]);
  assert.equal(down.seen[1].ifNoneMatch, null);
  assert.ok(isFound(after503, 9));
  // A 404 is an answer, not an outage.
  assert.equal(after404.kind, 'notFound');
  assert.equal(missing.seen.length, 1);
});

test('key history reader: holds the home domain to the same anchor and checks', async () => {
  const time = clock();
  const homeAnswers = [json(forked()), json(documentAt(7)), json(otherAccountDocument()), status(404)];
  let repositoryUp = true;
  const repository = routed((url) => (toHome(url) ? homeAnswers.shift() : repositoryUp ? json(documentAt(9)) : null));
  const source = readerWithHome(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  repositoryUp = false;
  time.now += 6 * MINUTE;
  const fork = await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const older = await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const other = await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const homeMissing = await source.lookup(ACCOUNT, 10);
  assert.equal(fork.code, LookupRefusal.Rewound);
  assert.ok(isFound(older, 9, true));
  assert.equal(other.code, LookupRefusal.WrongAccount);
  assert.equal(homeMissing.kind, 'unavailable');
  assert.ok(homeMissing.message.includes('repository') && homeMissing.message.includes('home domain'), homeMissing.message);
});

test("key history reader: keeps only the repository's ETags", async () => {
  const time = clock();
  let calls = 0;
  const repository = routed((url) => {
    if (toHome(url)) return json(documentAt(9), '"home9"');
    calls++;
    return calls === 1 ? json(documentAt(7), '"p7"') : calls === 2 ? status(503) : json(documentAt(9), '"p9"');
  });
  const source = readerWithHome(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  const viaHome = await source.lookup(ACCOUNT, 9);
  time.now += 6 * MINUTE;
  await source.lookup(ACCOUNT, 0);
  const toRepository = repository.seen.filter((seen) => !toHome(seen.url));
  const toHomeDomain = repository.seen.filter((seen) => toHome(seen.url));
  assert.ok(isFound(viaHome, 9));
  // The home domain was asked while the repository's "p7" chain was cached, and was sent no ETag.
  assert.equal(toHomeDomain.map((seen) => seen.ifNoneMatch), [null]);
  assert.equal([toRepository[1].ifNoneMatch, toRepository[2].ifNoneMatch], ['"p7"', null]);
});

// ---------------------------------------------------------------------------------------------------------------
// Limits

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
