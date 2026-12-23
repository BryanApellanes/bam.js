// How the key history reader judges a fetched chain against the cached one with the push judge (bam.protocol#252,
// mirroring bam.protocol#273's HttpAccountChainSourcePushShould as bam.py ports it; bam.js#47), and the reader fixes
// that ride with it: a lagging repository costs one request per interval (bam.protocol#266), the home domain is never
// sent the repository's ETag (bam.protocol#267), and a home document that doesn't read counts as the home domain being
// down (bam.protocol#268).
import {
  AccountKeyChainPush,
  KeyHistoryReader, KeyHistoryReaderOptions, LookupRefusal, RelyingPartyPolicy, encodeKeyHistory, envelopeHash, projectKeyHistory, toHex, utf8,
  verifyAccountKeyChain,
} from '../src/index.js';
import { assert, test } from './support/harness.js';
import { PASSKEYS, POLICY, PasskeyChain, RecoveryPasskey, vectorKey } from './support/passkey.js';
import {
  ACCOUNT, HOME, MINUTE, SECOND, START, bytes, forked, clock, devLevel, documentAt, gate, json, reader, readerWithHome, routed, scripted, status,
  toHome, unreachable, warnings, within,
} from './support/repository.js';

const HOME_HOST = new URL(HOME).host;
const WITH_POLICY = { relyingParties: POLICY };

async function tag(label) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(label))));
}

async function link(label) {
  return { op: 'link', domainTag: await tag('domain ' + label), handleTag: await tag('handle ' + label), nonce: 'link-nonce-0000000001' };
}

/** The chain as the repository serves it: its key history document. */
async function documentOf(envelopes) {
  const verified = await verifyAccountKeyChain(envelopes, { level: 'dev', relyingParties: POLICY });
  assert.ok(verified.verified, verified.message);
  return encodeKeyHistory(await projectKeyHistory(envelopes, verified.state));
}

/**
 * The passkey vectors' account (device p, then q and w added, then the recovery passkey listed at seq 3), and the
 * branches the tests fork from it at seq 4: the laptop's (device p) and the phone's (device q), and the phone's settled
 * by the shared passkey. Built once: ECDSA signatures are randomized, so each build of a branch has other hashes.
 */
const branches = await (async () => {
  const laptop = await vectorKey('account passkey device p');
  const phone = await vectorKey('account passkey device q');
  const tablet = await vectorKey('account passkey device w');
  const passkey = await RecoveryPasskey.create();
  const held = (await new PasskeyChain().byDevice(laptop, await link('laptop'))).envelopes;
  const pushed = (await new PasskeyChain().byDevice(phone, await link('phone'))).envelopes;
  const settling = new PasskeyChain();
  settling.envelopes = [...pushed];
  await settling.byPasskey(passkey, { op: 'settle', forkSeq: 4, discardedHash: await envelopeHash(held[4]) });
  const removed = (await new PasskeyChain().byDevice(phone, { op: 'remove-device', fingerprint: tablet.fingerprint, reason: 'compromised', compromisedSince: 1764633600 })).envelopes;
  const rewritten = (await new PasskeyChain().byDevice(tablet, await link('tablet'))).envelopes;
  const documents = {};
  for (const [name, envelopes] of Object.entries({ held, pushed, settled: settling.envelopes, removed, rewritten })) documents[name] = await documentOf(envelopes);
  return { account: PASSKEYS.accountId, ...documents };
})();

/**
 * A relying-party policy that can be switched off, as a host's changed configuration would. `answers` queues what its
 * next RP id checks say, one per check, before it goes back to `on`: a policy that answers differently from one call to
 * the next.
 */
function switchedPolicy(inner) {
  const switched = Object.create(inner, {
    on: { value: true, writable: true },
    answers: { value: [], writable: true },
    allowing: { value: true, writable: true },
    level: { get: () => inner.level },
    // The origin check follows the RP id check made just before it, for the same entry.
    allowsRpId: { value: (rpId) => (switched.allowing = switched.answers.length > 0 ? switched.answers.shift() : switched.on) && inner.allowsRpId(rpId) },
    allowsOrigin: { value: (rpId, origin) => switched.allowing && inner.allowsOrigin(rpId, origin) },
  });
  return switched;
}

/** Caches `held`, then six minutes later is served `second`. */
async function second(held, served, options) {
  const time = clock();
  const source = reader(scripted(json(held), json(served)).fetch, time, options);
  await source.lookup(branches.account, 0);
  time.now += 6 * MINUTE;
  return { result: await source.lookup(branches.account, 0), time };
}

const isFound = (result, headSeq, fetchedAt) => result?.kind === 'found' && result.state.headSeq === headSeq && (fetchedAt === undefined || result.fetchedAt === fetchedAt);
const isRefused = (result, code, contains) => result?.kind === 'refused' && result.code === code && (contains === undefined || result.message.includes(contains));
const show = (result) => JSON.stringify({ kind: result?.kind, code: result?.code, message: result?.message, head: result?.state?.headSeq });

// ---------------------------------------------------------------------------------------------------------------
// Judging

test('key history reader push: takes a chain that settles a fork over the cached one', async () => {
  const fork = (await second(branches.held, branches.pushed, WITH_POLICY)).result;
  const { result: settled, time } = await second(branches.held, branches.settled, WITH_POLICY);
  const noPolicy = (await second(branches.held, branches.settled, {})).result;
  assert.ok(isRefused(fork, LookupRefusal.Rewound, 'forks'), show(fork));
  assert.ok(isFound(settled, 5, time.now) && !settled.fromCache, show(settled));
  assert.ok(isRefused(noPolicy, LookupRefusal.Unverified), show(noPolicy));
});

test('key history reader push: keeps a settled chain when the discarded branch comes back', async () => {
  const time = clock();
  const repository = scripted(json(branches.held, '"held"'), json(branches.settled, '"settled"'), json(branches.held, '"held"'), status(304));
  const source = reader(repository.fetch, time, WITH_POLICY);
  const answers = [];
  for (let i = 0; i < 4; i++) {
    answers.push(await source.lookup(branches.account, 0));
    time.now += 6 * MINUTE;
  }
  assert.ok(isFound(answers[1], 5), show(answers[1]));
  assert.ok(isRefused(answers[2], LookupRefusal.Rewound), show(answers[2]));
  assert.equal(repository.seen[3].ifNoneMatch, '"settled"');
  assert.ok(isFound(answers[3], 5), show(answers[3]));
});

test('key history reader push: refuses a removed device rewriting history', async () => {
  const { result } = await second(branches.removed, branches.rewritten, {});
  assert.ok(isRefused(result, LookupRefusal.Rewound, 'removed'), show(result));
});

test('key history reader push: refuses a relying-party policy for another level', () => {
  const testLevel = RelyingPartyPolicy.forLevel('test', [{ rpId: 'whoiam.is', origins: ['https://test.whoiam.is'] }]);
  const error = assert.throws(() => new KeyHistoryReader({ level: devLevel(), options: { relyingParties: testLevel }, fetch: scripted().fetch }));
  assert.ok(error instanceof TypeError && error.message.includes('test'), String(error));
  assert.ok(assert.throws(() => new KeyHistoryReader({ level: devLevel(), options: { relyingParties: 'whoiam.is' } })) instanceof TypeError);
  assert.equal(new KeyHistoryReader({ level: devLevel(), options: { relyingParties: RelyingPartyPolicy.NONE } }).level.level, 'dev');
});

test('key history reader push: cuts a cached chain that no longer verifies back to the entries that do', async () => {
  // The settle at seq 5 stops verifying; what is left (head 4, the phone's link) still anchors the account, so the
  // laptop's branch, which forks from it at seq 4, is rewound.
  const seen = warnings();
  const policy = switchedPolicy(POLICY);
  const time = clock();
  const source = reader(scripted(json(branches.settled), json(branches.held)).fetch, time, { relyingParties: policy }, { logger: seen.logger });
  assert.ok(isFound(await source.lookup(branches.account, 0), 5));
  policy.on = false;
  time.now += 6 * MINUTE;
  const after = await source.lookup(branches.account, 0);
  assert.ok(isRefused(after, LookupRefusal.Rewound, 'head 4'), show(after));
  assert.equal(seen.messages.length, 1, JSON.stringify(seen.messages));
  assert.ok(seen.messages[0].includes(branches.account) && seen.messages[0].includes('seq 5'), seen.messages[0]);
});

test('key history reader push: refuses a cached chain that stopped verifying when the 304 comes back', async () => {
  const policy = switchedPolicy(POLICY);
  const time = clock();
  const repository = scripted(json(branches.settled, '"settled"'), status(304), json(branches.settled, '"settled"'));
  const source = reader(repository.fetch, time, { relyingParties: policy }, { logger: warnings().logger });
  await source.lookup(branches.account, 0);
  policy.on = false;
  time.now += 6 * MINUTE;
  const revalidated = await source.lookup(branches.account, 0);
  time.now += 6 * MINUTE;
  const again = await source.lookup(branches.account, 0);
  assert.ok(isRefused(revalidated, LookupRefusal.Unverified), show(revalidated));
  assert.ok(isRefused(again, LookupRefusal.Unverified), show(again));
  assert.equal(repository.seen[2].ifNoneMatch, null, 'the cut-back chain carries no ETag');
});

/** A reader whose judge, once `holding` is set, waits at a gate the test opens. */
function heldReader(fetch, time, options = {}) {
  const held = { holding: false, gate: gate() };
  const real = new AccountKeyChainPush({ level: 'dev', maximumEntries: 1024, relyingParties: options.relyingParties });
  const push = {
    async judge(accepted, pushed) {
      if (held.holding) await held.gate.wait();
      return real.judge(accepted, pushed);
    },
  };
  held.source = new KeyHistoryReader({ level: devLevel(), options, fetch, clock: time.read, monotonicClock: time.readForward, push });
  return held;
}

/** The passkey account's documents for its first and later fetches; the vector account's for every fetch. */
function twoAccounts() {
  let fetches = 0;
  return routed((url) => {
    if (url.includes(ACCOUNT)) return json(documentAt(9));
    fetches++;
    return json(fetches === 1 ? branches.held : branches.pushed);
  });
}

test("key history reader push: another account's lookup finishes while one account's judge is held", async () => {
  const time = clock();
  const held = heldReader(twoAccounts().fetch, time);
  await held.source.lookup(branches.account, 0);
  time.now += 6 * MINUTE;
  held.holding = true;
  const judging = held.source.lookup(branches.account, 0);
  try {
    await within(held.gate.reached, 10 * SECOND, 'reaching the judge');
    const other = await within(held.source.lookup(ACCOUNT, 0), 5 * SECOND, "another account's lookup");
    assert.ok(isFound(other, 9), show(other));
  } finally {
    held.gate.open();
  }
  const judged = await judging;
  assert.ok(isRefused(judged, LookupRefusal.Rewound), show(judged));
});

test('key history reader push: judges again when the cached entry changed while the judge ran', async () => {
  // With room for one account, the other account's chain evicts the held one while its fork is judged; the anchor is
  // gone, so the fork is judged again against nothing and stored, rather than refused against an entry no longer cached.
  const time = clock();
  const held = heldReader(twoAccounts().fetch, time, { maximumCachedAccounts: 1 });
  await held.source.lookup(branches.account, 0);
  time.now += 6 * MINUTE;
  held.holding = true;
  const judging = held.source.lookup(branches.account, 0);
  try {
    await within(held.gate.reached, 10 * SECOND, 'reaching the judge');
    assert.ok(isFound(await held.source.lookup(ACCOUNT, 0), 9));
  } finally {
    held.gate.open();
  }
  const judged = await judging;
  assert.ok(isFound(judged, 4) && !judged.fromCache, show(judged));
});

// ---------------------------------------------------------------------------------------------------------------
// Undecided: the paths a real verifier and a single-request fetch can't reach on their own, held to their contract
// (bam.py#28 review)

test('key history reader push: verifies the fetched chain alone when nothing of the cached one verifies', async () => {
  // Nothing of a cached chain fails to verify when its policy stays the same: the entries before the first refused one
  // verified a moment ago. A policy that answers differently from one call to the next reaches it. The cached chain
  // carries passkey-signed entries at seqs 4 and 5; its check allows the first and refuses the second, so it is refused
  // at seq 5, and then the cut back to seqs 0 to 4 is refused at seq 4. Genesis is signed by a device key, which no
  // policy can refuse, and a result's envelopes are copies, so this is the way left to drop the anchor.
  const passkey = await RecoveryPasskey.create();
  const deviceQ = await vectorKey('account passkey device q');
  const deviceW = await vectorKey('account passkey device w');
  const retire = (key) => ({ op: 'remove-device', fingerprint: key.fingerprint, reason: 'retired', compromisedSince: null });
  const chain = await new PasskeyChain().byPasskey(passkey, retire(deviceQ));
  await chain.byPasskey(passkey, retire(deviceW));
  const seen = warnings();
  const policy = switchedPolicy(POLICY);
  const time = clock();
  const repository = scripted(json(await documentOf(chain.envelopes), '"a"'), status(304), unreachable);
  const source = reader(repository.fetch, time, { relyingParties: policy }, { logger: seen.logger });
  assert.ok(isFound(await source.lookup(branches.account, 0), 5));
  policy.on = false;
  policy.answers = [true];
  time.now += 6 * MINUTE;
  const revalidated = await source.lookup(branches.account, 0);
  time.now += 6 * MINUTE;
  const offline = await source.lookup(branches.account, 0);
  assert.ok(isRefused(revalidated, LookupRefusal.Unverified), show(revalidated));
  assert.equal(seen.messages.length, 1, JSON.stringify(seen.messages));
  assert.ok(seen.messages[0].includes('seq 5') && seen.messages[0].includes('no part of it does'), seen.messages[0]);
  assert.equal(offline.kind, 'unavailable', 'the dropped chain is no longer cached');
  assert.equal(repository.seen.length, 3);
});

test('key history reader push: answers unavailable and keeps the cache when the judge rejects', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(7)), json(documentAt(9)));
  let raising = false;
  const real = new AccountKeyChainPush({ level: 'dev' });
  const push = {
    judge(accepted, pushed) {
      return raising ? Promise.reject(new RangeError("The accepted chain doesn't verify.")) : real.judge(accepted, pushed);
    },
  };
  const source = new KeyHistoryReader({ level: devLevel(), fetch: repository.fetch, clock: time.read, monotonicClock: time.readForward, push });
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  raising = true;
  const result = await source.lookup(ACCOUNT, 9);
  // Within refetchAfter the error is replayed, and the cached chain answers a seq it reaches without asking.
  const cached = await source.lookup(ACCOUNT, 0);
  assert.equal(result.kind, 'unavailable', show(result));
  assert.ok(result.message.includes("verified and then didn't"), result.message);
  assert.ok(isFound(cached, 7, START) && cached.fromCache, 'the cached chain is left as it was: ' + show(cached));
  assert.equal(repository.seen.length, 2);
});

test('key history reader push: gives up after four judgements when the cached entry keeps changing', async () => {
  // Fetches for one account share one request, so another settle for it only runs alongside one whose lookups all
  // aborted. Four such lookups each fetch head 8 and wait in the judge; the lookup under test fetches head 9, and each
  // time it is judged it lets one of them finish, which replaces the cached entry before its own judgement returns.
  const time = clock();
  let fetches = 0;
  const repository = routed(() => {
    fetches++;
    return json(documentAt(fetches === 1 ? 7 : fetches <= 5 ? 8 : 9));
  });
  const real = new AccountKeyChainPush({ level: 'dev' });
  const waiting = [];
  const stamps = [];
  let calls = 0;
  let source = null;
  // Resolves once a lookup the cache answers on its own says the entry was confirmed at `stamp`. A lookup the cache
  // can't answer joins the fetch under test, and is aborted.
  const storedAt = async (stamp) => {
    for (;;) {
      const probe = new AbortController();
      const looking = source.lookup(ACCOUNT, 0, probe.signal);
      await new Promise((resolve) => setTimeout(resolve, 1));
      probe.abort();
      const answer = await looking.catch(() => null);
      if (answer?.fetchedAt === stamp) return;
    }
  };
  const push = {
    async judge(accepted, pushed) {
      if (pushed.length === 9) {
        const opened = gate();
        waiting.push(opened);
        await opened.wait();
      } else if (pushed.length === 10) {
        const index = calls++;
        if (index < waiting.length) {
          waiting[index].open();
          await within(storedAt(stamps[index]), 10 * SECOND, `the entry stored by the ${index + 1}th settle`);
        }
      }
      return real.judge(accepted, pushed);
    },
  };
  source = new KeyHistoryReader({ level: devLevel(), fetch: repository.fetch, clock: time.read, monotonicClock: time.readForward, push });
  await source.lookup(ACCOUNT, 0);
  time.now += 6 * MINUTE;
  for (let i = 0; i < 4; i++) {
    time.now += SECOND;
    stamps.push(time.now);
    const leaving = new AbortController();
    const left = source.lookup(ACCOUNT, 0, leaving.signal);
    await within((async () => { while (waiting.length <= i) await new Promise((resolve) => setTimeout(resolve, 1)); })(), 10 * SECOND, 'a settle reaching the judge');
    leaving.abort();
    await left.catch(() => {});
  }
  time.now += SECOND;
  const result = await within(source.lookup(ACCOUNT, 9), 30 * SECOND, 'the lookup under test');
  assert.equal(result.kind, 'unavailable', show(result));
  assert.ok(result.message.includes('kept changing'), result.message);
  assert.equal(calls, 4);
  // The chain under test (head 9) was never stored: the cache holds what the other settles stored.
  const after = await source.lookup(ACCOUNT, 0);
  assert.ok(isFound(after, 8, stamps[3]) && after.fromCache, show(after));
});

// ---------------------------------------------------------------------------------------------------------------
// Renewing

test('key history reader push: holds the chain to the real elapsed time after the clock moves back and catches up (bam.protocol#283)', async () => {
  // The wall clock is set back two days, then 48h10m really pass, so it reads ten minutes past the fetch.
  const time = clock();
  let up = true;
  const repository = routed(() => (up ? json(documentAt(9)) : status(503)));
  const source = reader(repository.fetch, time, { maximumStaleFor: 24 * 60 * MINUTE });
  await source.lookup(ACCOUNT, 9);
  up = false;
  time.now -= 48 * 60 * MINUTE;
  time.advance(48 * 60 * MINUTE + 10 * MINUTE);
  const caughtUp = await source.lookup(ACCOUNT, 9);
  assert.equal(caughtUp.kind, 'unavailable', JSON.stringify(caughtUp));
  assert.ok(caughtUp.message.includes(`${(48 * 60 + 10) * MINUTE} ms ago`), caughtUp.message);
});

test('key history reader push: goes stale when the monotonic clock stops while the machine sleeps (bam.protocol#283)', async () => {
  // Only the wall clock moves: two hours of sleep.
  const time = clock();
  let up = true;
  const repository = routed(() => (up ? json(documentAt(9)) : status(503)));
  const source = reader(repository.fetch, time, { maximumStaleFor: 60 * MINUTE });
  await source.lookup(ACCOUNT, 9);
  up = false;
  time.now += 2 * 60 * MINUTE;
  const slept = await source.lookup(ACCOUNT, 9);
  assert.equal(slept.kind, 'unavailable', JSON.stringify(slept));
  assert.ok(slept.message.includes(`${2 * 60 * MINUTE} ms ago`), slept.message);
  assert.equal(repository.seen.length, 2, 'past cacheFor on the wall clock, the repository was asked');
});

test('key history reader push: treats a chain confirmed after now as stale (bam.protocol#280)', async () => {
  // The forward clock reads earlier than at the fetch (an injected clock; performance.now never does).
  const time = clock();
  let up = true;
  const repository = routed(() => (up ? json(documentAt(9)) : status(503)));
  const source = reader(repository.fetch, time, { maximumStaleFor: 3600000 });
  await source.lookup(ACCOUNT, 9);
  up = false;
  time.forward -= 48 * 3600000;
  const back = await source.lookup(ACCOUNT, 9);
  assert.equal(back.kind, 'unavailable', JSON.stringify(back));
  assert.ok(back.message.includes('maximumStaleFor'), back.message);
  assert.ok(back.message.includes('clock moved back'), back.message);
  assert.equal(repository.seen.length, 2, 'a chain confirmed after now is not fresh, so the repository was asked');
});

test('key history reader push: says a clock read no number when a reading is not finite (bam.py#38)', async () => {
  for (const reading of ['forward', 'now']) {
    for (const value of [NaN, Infinity]) {
      const time = clock();
      let up = true;
      const repository = routed(() => (up ? json(documentAt(9)) : status(503)));
      const source = reader(repository.fetch, time, { maximumStaleFor: 3600000 });
      await source.lookup(ACCOUNT, 9);
      up = false;
      time[reading] = value;
      const unmeasured = await source.lookup(ACCOUNT, 9);
      const label = `${reading}=${value}`;
      assert.equal(unmeasured.kind, 'unavailable', `${label}: ${JSON.stringify(unmeasured)}`);
      assert.ok(unmeasured.message.includes('maximumStaleFor'), `${label}: ${unmeasured.message}`);
      assert.ok(unmeasured.message.includes('read no number'), `${label}: ${unmeasured.message}`);
      assert.equal(repository.seen.length, 2, `${label}: an unmeasurable age is not fresh, so the repository was asked`);
    }
  }
});

test("key history reader push: holds a lagging repository's older chain to maximumStaleFor when the clock moved back (bam.protocol#280)", async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9)), json(documentAt(7)));
  const source = reader(repository.fetch, time, { maximumStaleFor: 60 * MINUTE });
  await source.lookup(ACCOUNT, 9);
  time.forward -= 48 * 60 * MINUTE;
  const back = await source.lookup(ACCOUNT, 9);
  assert.equal(back.kind, 'unavailable', JSON.stringify(back));
  assert.ok(back.message.includes('clock moved back'), back.message);
  assert.equal(repository.seen.length, 2);
});

test('key history reader push: holds a replayed older chain to maximumStaleFor', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9)), json(documentAt(7)));
  const source = reader(repository.fetch, time, { maximumStaleFor: 60 * MINUTE });
  await source.lookup(ACCOUNT, 9);
  time.now += 3590 * SECOND;
  const behind = await source.lookup(ACCOUNT, 9);
  time.now += 12 * SECOND;
  const replayed = await source.lookup(ACCOUNT, 9);
  assert.ok(isFound(behind, 9), show(behind));
  assert.equal(replayed.kind, 'unavailable', show(replayed));
  assert.ok(replayed.message.includes('maximumStaleFor'), replayed.message);
  assert.equal(repository.seen.length, 2, 'the replay answered without asking');
});

test('key history reader push: renews the cached chain when the same chain comes back', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9), '"a"'), json(documentAt(9), '"b"'), unreachable, json(documentAt(9), '"c"'));
  const source = reader(repository.fetch, time, { maximumStaleFor: 60 * MINUTE });
  await source.lookup(ACCOUNT, 9);
  time.now += 50 * MINUTE;
  const again = await source.lookup(ACCOUNT, 9);
  time.now += 20 * MINUTE;
  const offline = await source.lookup(ACCOUNT, 9);
  time.now += MINUTE;
  await source.lookup(ACCOUNT, 9);
  assert.ok(isFound(again, 9, START + 50 * MINUTE), show(again));
  assert.ok(isFound(offline, 9, START + 50 * MINUTE), show(offline));
  assert.equal(repository.seen[3].ifNoneMatch, '"b"');
});

test('key history reader push: never holds back a chain the fetch stored, however long it took', async () => {
  const time = clock();
  const slow = () => {
    time.now += 6 * SECOND;
    return json(documentAt(9))();
  };
  const options = { cacheFor: 5 * SECOND, maximumStaleFor: 5 * SECOND, fetchTimeout: 10 * SECOND };
  const result = await reader(scripted(slow).fetch, time, options).lookup(ACCOUNT, 9);
  assert.ok(isFound(result, 9, START), show(result));
});

test('key history reader push: asks a lagging repository once per refetchAfter', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9)), json(documentAt(7)));
  const source = reader(repository.fetch, time);
  await source.lookup(ACCOUNT, 9);
  time.now += 6 * MINUTE;
  const answers = [];
  for (let i = 0; i < 50; i++) answers.push(await source.lookup(ACCOUNT, 9));
  const requestsWithin = repository.seen.length;
  time.now += new KeyHistoryReaderOptions().refetchAfter + SECOND;
  await source.lookup(ACCOUNT, 9);
  assert.ok(answers.every((answer) => isFound(answer, 9, START)), show(answers[1]));
  assert.equal([requestsWithin, repository.seen.length], [2, 3]);
});

// ---------------------------------------------------------------------------------------------------------------
// The home domain

test("key history reader push: never sends the home domain the repository's ETag", async () => {
  let up = true;
  const time = clock();
  const repository = routed((url) => (toHome(url) ? json(documentAt(9), '"home9"') : up ? json(documentAt(7), '"p7"') : status(503)));
  const source = readerWithHome(repository.fetch, time);
  await source.lookup(ACCOUNT, 0);
  up = false;
  time.now += 6 * MINUTE;
  await source.lookup(ACCOUNT, 7);
  const toRepository = repository.seen.filter((seen) => !toHome(seen.url));
  const home = repository.seen.filter((seen) => toHome(seen.url));
  assert.equal(toRepository[1].ifNoneMatch, '"p7"');
  assert.equal(home.map((seen) => seen.ifNoneMatch), [null]);
});

test("key history reader push: keeps the repository's ETag when the home domain serves the same chain", async () => {
  let calls = 0;
  const time = clock();
  const repository = routed((url) => {
    if (toHome(url)) return json(documentAt(9), '"home9"');
    calls++;
    return calls === 2 ? status(503) : json(documentAt(9), '"p9"');
  });
  const source = readerWithHome(repository.fetch, time);
  await source.lookup(ACCOUNT, 9);
  time.now += 6 * MINUTE;
  const viaHome = await source.lookup(ACCOUNT, 9);
  time.now += 6 * MINUTE;
  await source.lookup(ACCOUNT, 9);
  const toRepository = repository.seen.filter((seen) => !toHome(seen.url));
  assert.ok(isFound(viaHome, 9, START + 6 * MINUTE), show(viaHome));
  assert.equal(toRepository[2].ifNoneMatch, '"p9"');
});

test("key history reader push: treats a home document that doesn't read as the home domain being down", async () => {
  const seen = warnings();
  const time = clock();
  const maintenance = '<html>maintenance</html>';
  let up = true;
  const cached = readerWithHome(routed((url) => (toHome(url) ? json(maintenance) : up ? json(documentAt(9)) : null)).fetch, time, {}, { logger: seen.logger });
  await cached.lookup(ACCOUNT, 0);
  up = false;
  time.now += 6 * MINUTE;
  const malformedWithCache = await cached.lookup(ACCOUNT, 9);

  const tooLarge = routed((url) => (toHome(url) ? bytes(new Uint8Array(2048)) : null));
  const small = { maximumDocumentBytes: 1024, maximumCachedBytes: 1024 };
  const tooLargeNoCache = await readerWithHome(tooLarge.fetch, time, small, { logger: seen.logger }).lookup(ACCOUNT, 0);

  const everywhere = routed(() => json(maintenance));
  const fromRepository = await readerWithHome(everywhere.fetch, time, {}, { logger: seen.logger }).lookup(ACCOUNT, 0);

  assert.ok(isFound(malformedWithCache, 9, START), show(malformedWithCache));
  assert.equal(tooLargeNoCache.kind, 'unavailable');
  assert.ok(tooLargeNoCache.message.includes('TooLarge'), tooLargeNoCache.message);
  assert.ok(isRefused(fromRepository, LookupRefusal.Malformed), show(fromRepository));
  assert.equal(seen.messages.length, 2, JSON.stringify(seen.messages));
  assert.ok(seen.messages.every((message) => message.includes(HOME_HOST)), JSON.stringify(seen.messages));
});

test('key history reader push: never asks the home domain for a shared fetch every waiter abandoned', async () => {
  // The only waiter aborts a few microtasks after the repository's 503, at each point up to and past where the home
  // fetch starts: once it has aborted, no home request goes out with a live signal.
  for (let hops = 0; hops <= 12; hops++) {
    const caller = new AbortController();
    let liveAfterAbort = false;
    const repository = routed((url, init) => {
      if (toHome(url)) {
        liveAfterAbort ||= caller.signal.aborted && !init.signal.aborted;
        return json(documentAt(9));
      }
      let left = hops;
      const tick = () => (left-- > 0 ? queueMicrotask(tick) : caller.abort());
      queueMicrotask(tick);
      return status(503);
    });
    const looking = readerWithHome(repository.fetch).lookup(ACCOUNT, 0, caller.signal);
    assert.equal((await assert.rejects(looking)).name, 'AbortError', `after ${hops} hops`);
    for (let i = 0; i < 5; i++) await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(liveAfterAbort, false, `after ${hops} hops the home domain was asked after the abort`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Copies: nothing a lookup hands out aliases the cached anchor (bam.js#48 review)

test('key history reader push: a write into a returned envelope does not strip the rewind anchor', async () => {
  const time = clock();
  const source = reader(scripted(json(documentAt(9)), json(forked())).fetch, time);
  const first = await source.lookup(ACCOUNT, 0);
  first.chain[0][0] ^= 0xff;
  time.now += 6 * MINUTE;
  const fork = await source.lookup(ACCOUNT, 0);
  assert.ok(isRefused(fork, LookupRefusal.Rewound), show(fork));
});

test('key history reader push: every found result carries copies of its own', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9), '"h9"'), status(304), json(documentAt(7)), json(forked()));
  const source = reader(repository.fetch, time);
  const spoil = (result) => {
    assert.ok(Object.isFrozen(result.chain), 'the chain is frozen');
    for (const envelope of result.chain) envelope.fill(0);
  };
  const fetched = await source.lookup(ACCOUNT, 0);
  const pristine = fetched.chain.map((envelope) => toHex(envelope));
  spoil(fetched);
  const hit = await source.lookup(ACCOUNT, 0);
  assert.equal(hit.chain.map((envelope) => toHex(envelope)), pristine, 'a cache hit');
  spoil(hit);
  time.now += 6 * MINUTE;
  const notModified = await source.lookup(ACCOUNT, 0);
  assert.ok(isFound(notModified, 9) && notModified.fromCache, show(notModified));
  assert.equal(notModified.chain.map((envelope) => toHex(envelope)), pristine, 'a 304');
  spoil(notModified);
  time.now += 6 * MINUTE;
  const behind = await source.lookup(ACCOUNT, 9);
  assert.ok(isFound(behind, 9) && behind.fromCache, show(behind));
  assert.equal(behind.chain.map((envelope) => toHex(envelope)), pristine, 'a Behind answer');
  spoil(behind);
  const replayed = await source.lookup(ACCOUNT, 9);
  assert.equal(replayed.chain.map((envelope) => toHex(envelope)), pristine, 'a Behind replay');
  spoil(replayed);
  time.now += 6 * MINUTE;
  const fork = await source.lookup(ACCOUNT, 0);
  assert.ok(isRefused(fork, LookupRefusal.Rewound), show(fork));
  assert.equal(repository.seen.length, 4);
});

test('key history reader push: a cut-back chain is handed out as copies too', async () => {
  const policy = switchedPolicy(POLICY);
  const time = clock();
  const repository = scripted(json(branches.settled), json(branches.held), unreachable);
  const source = reader(repository.fetch, time, { relyingParties: policy }, { logger: warnings().logger });
  await source.lookup(branches.account, 0);
  policy.on = false;
  time.now += 6 * MINUTE;
  assert.ok(isRefused(await source.lookup(branches.account, 0), LookupRefusal.Rewound));
  time.now += new KeyHistoryReaderOptions().refetchAfter;
  const cut = await source.lookup(branches.account, 4);
  assert.ok(isFound(cut, 4) && cut.fromCache, show(cut));
  const pristine = cut.chain.map((envelope) => toHex(envelope));
  for (const envelope of cut.chain) envelope.fill(0);
  const again = await source.lookup(branches.account, 4);
  assert.equal(again.chain.map((envelope) => toHex(envelope)), pristine);
});

// ---------------------------------------------------------------------------------------------------------------
// Replays past the head (bam.protocol#279): nothing answered from the cache is older than maximumStaleFor

test('key history reader push: a seq past the head replayed after a Behind answer is held to maximumStaleFor', async () => {
  const time = clock();
  const repository = scripted(json(documentAt(9)), json(documentAt(7)));
  const source = reader(repository.fetch, time, { maximumStaleFor: 60 * MINUTE });
  await source.lookup(ACCOUNT, 9);
  time.now += 3590 * SECOND;
  const behind = await source.lookup(ACCOUNT, 9);
  time.now += 12 * SECOND;
  const pastHead = await source.lookup(ACCOUNT, 10);
  assert.ok(isFound(behind, 9), show(behind));
  assert.equal(pastHead.kind, 'unavailable', show(pastHead));
  assert.ok(pastHead.message.includes('maximumStaleFor'), pastHead.message);
  assert.equal(repository.seen.length, 2, 'the replay answered without asking');
});

test('key history reader push: a seq past the head replayed after a found answer is held to maximumStaleFor', async () => {
  // A fetch that took longer than the bound: its chain was confirmed when the fetch started, so a replay just after it
  // answers a chain older than maximumStaleFor.
  const time = clock();
  const slow = () => {
    time.now += 6 * SECOND;
    return json(documentAt(7))();
  };
  const repository = scripted(slow);
  const source = reader(repository.fetch, time, { cacheFor: 5 * SECOND, maximumStaleFor: 5 * SECOND, fetchTimeout: 10 * SECOND });
  const first = await source.lookup(ACCOUNT, 7);
  const pastHead = await source.lookup(ACCOUNT, 9);
  assert.ok(isFound(first, 7, START), show(first));
  assert.equal(pastHead.kind, 'unavailable', show(pastHead));
  assert.ok(pastHead.message.includes('maximumStaleFor'), pastHead.message);
  assert.equal(repository.seen.length, 1, 'the replay answered without asking');
});
