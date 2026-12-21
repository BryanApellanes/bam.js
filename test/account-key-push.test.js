// Holds the push judge (bam.js#41, bam.protocol#252) to bam.protocol's account-key-chain-push vectors, the ones the C#
// AccountKeyChainPush is held to, and to what they don't reach: a broken accepted chain, a refused push, the inputs,
// and the settle's fork seq.
import { AccountKeyChainPush, AccountKeyPushResult, b64Decode, envelopeHash } from '../src/index.js';
import { assert, test } from './support/harness.js';
import { PASSKEYS, POLICY, PUSH, PasskeyChain, RecoveryPasskey, policyOf, vectorKey } from './support/passkey.js';

const PAIRS = 27;
const judge = () => new AccountKeyChainPush({ level: PUSH.relyingPartyPolicy.level, relyingParties: policyOf(PUSH) });
const chain = (envelopes) => envelopes.map(b64Decode);
const retire = (key) => ({ op: 'remove-device', fingerprint: key.fingerprint, reason: 'retired', compromisedSince: null });

// The expected and actual results in one spelling, as the C# test spells them.
function expected(expect) {
  switch (expect.result) {
    case 'Extended': return `Extended first=${expect.firstNewSeq} head=${expect.headSeq}`;
    case 'ConflictBelowHead': return `ConflictBelowHead seq=${expect.seq} hash=${expect.envelopeHash} signer=${expect.signer}`;
    case 'Fork': return `Fork seq=${expect.forkSeq} held=${expect.heldBranch.join(',')} pushed=${expect.pushedBranch.join(',')}`;
    case 'Settled': return `Settled seq=${expect.forkSeq} discarded=${expect.discardedBranch.join(',')} head=${expect.headSeq}`;
    default: return expect.result;
  }
}

function actual(result) {
  switch (result.result) {
    case AccountKeyPushResult.Extended: return `Extended first=${result.firstNewSeq} head=${result.state.headSeq}`;
    case AccountKeyPushResult.ConflictBelowHead: return `ConflictBelowHead seq=${result.seq} hash=${result.envelopeHash} signer=${result.signer}`;
    case AccountKeyPushResult.Fork: return `Fork seq=${result.forkSeq} held=${result.heldBranch.join(',')} pushed=${result.pushedBranch.join(',')}`;
    case AccountKeyPushResult.Settled: return `Settled seq=${result.forkSeq} discarded=${result.discardedBranch.join(',')} head=${result.state.headSeq}`;
    case AccountKeyPushResult.Refused: return `Refused ${result.code}@${result.seq}`;
    default: return result.result;
  }
}

test('push: judges every vector pair as the file says', async () => {
  assert.equal(PUSH.pairs.length, PAIRS);
  for (const pair of PUSH.pairs) {
    const result = await judge().judge(chain(pair.acceptedBase64), chain(pair.pushedBase64));
    assert.equal(actual(result), expected(pair.expect), pair.name);
    assert.equal(result.accepted, ['Extended', 'Settled'].includes(pair.expect.result), pair.name);
    assert.ok(Object.isFrozen(result));
  }
});

test('push: settling needs the relying parties', async () => {
  const pair = PUSH.pairs.find((item) => item.expect.result === 'Settled');
  const result = await new AccountKeyChainPush({ level: 'dev' }).judge(chain(pair.acceptedBase64), chain(pair.pushedBase64));
  assert.equal(actual(result).split('@')[0], 'Refused RpIdNotAllowed');
});

test('push: takes the domain holding no chain as a first push', async () => {
  const pushed = chain(PUSH.pairs[1].pushedBase64);
  assert.equal(actual(await judge().judge([], pushed)), `Extended first=0 head=${pushed.length - 1}`);
});

test('push: refuses a push that does not verify, without rejecting', async () => {
  const accepted = chain(PUSH.pairs[1].acceptedBase64);
  const pushed = chain(PUSH.pairs[1].pushedBase64);
  assert.equal(actual(await judge().judge(accepted, [])), 'Refused EmptyChain@-1');
  assert.equal(actual(await judge().judge(accepted, null)), 'Refused EmptyChain@-1');
  assert.equal(actual(await judge().judge(accepted, [...pushed.slice(0, 2), new Uint8Array(3)])), 'Refused MalformedEnvelope@2');
  assert.equal(actual(await judge().judge(accepted, [...pushed.slice(0, 2), 'x'])), 'Refused EnvelopeTooLarge@2');
  assert.equal(actual(await judge().judge(accepted, pushed.slice(1))), 'Refused SeqOutOfOrder@0');
  assert.equal((await judge().judge(accepted, [])).accepted, false);
});

test('push: rejects when the accepted chain itself does not verify', async () => {
  const pushed = chain(PUSH.pairs[1].pushedBase64);
  for (const broken of [pushed.slice(1), [...pushed.slice(0, 2), new Uint8Array(3)]]) {
    assert.ok((await assert.rejects(judge().judge(broken, pushed))) instanceof RangeError);
  }
  assert.ok((await assert.rejects(judge().judge(null, pushed))) instanceof TypeError);
});

test('push: needs valid verifier options', () => {
  assert.throws(() => new AccountKeyChainPush({ level: 'staging' }));
  assert.throws(() => new AccountKeyChainPush({ level: 'prod', relyingParties: POLICY }));
  assert.throws(() => new AccountKeyChainPush());
});

test('push: settles only on a settle naming the fork seq itself', async () => {
  // The held entry's hash under another fork seq doesn't settle this fork (C#: settle.ForkSeq == forkSeq).
  const passkey = await RecoveryPasskey.create();
  const deviceQ = await vectorKey('account passkey device q');
  const deviceW = await vectorKey('account passkey device w');
  const verifier = new AccountKeyChainPush({ level: 'dev', relyingParties: POLICY });
  const held = await new PasskeyChain().byPasskey(passkey, retire(deviceW));
  const heldAtFork = await envelopeHash(held.envelopes[4]);
  for (const [named, verdict] of [[5, 'Fork'], [4, 'Settled']]) {
    const pushed = await new PasskeyChain().byPasskey(passkey, retire(deviceQ));
    await pushed.byPasskey(passkey, retire(deviceW));
    await pushed.byPasskey(passkey, { op: 'settle', forkSeq: named, discardedHash: heldAtFork });
    const result = await verifier.judge(held.envelopes, pushed.envelopes);
    assert.equal([result.result, result.forkSeq], [verdict, 4], `fork seq named ${named}`);
  }
  assert.ok(PASSKEYS.chain.length > 4);
});

test("push: judges every settle in one pass, so a thief's settles don't hide the shared passkey's", async () => {
  // C#: AccountKeyChainPushShould.JudgeEverySettleInOnePass.
  const shared = await RecoveryPasskey.create();
  const thief = await RecoveryPasskey.create({ keyName: 'account passkey stranger', salt: new Uint8Array(16).fill(3), credentialId: new Uint8Array(16).fill(4) });
  const deviceQ = await vectorKey('account passkey device q');
  const deviceW = await vectorKey('account passkey device w');
  const verifier = new AccountKeyChainPush({ level: 'dev', relyingParties: POLICY });
  const held = await new PasskeyChain().byPasskey(shared, retire(deviceW));
  const settle = { op: 'settle', forkSeq: 4, discardedHash: await envelopeHash(held.envelopes[4]) };
  const pushed = await new PasskeyChain().byDevice(deviceQ, thief.listing());
  for (let i = 0; i < 5; i++) await pushed.byPasskey(thief, settle);
  const onlyThief = await verifier.judge(held.envelopes, pushed.envelopes);
  assert.equal([onlyThief.result, onlyThief.forkSeq], ['Fork', 4], 'settles by a passkey listed after the fork settle nothing');
  await pushed.byPasskey(shared, settle);
  const thenShared = await verifier.judge(held.envelopes, pushed.envelopes);
  assert.equal([thenShared.result, thenShared.forkSeq], ['Settled', 4], "and they don't hide the shared passkey's settle after them");
});

test("push: a held-branch settle by a passkey re-listed after the fork isn't the first settle", async () => {
  // A stolen device removes the shared passkey and lists the same rptag and credential id with its own key (it holds the
  // salt), then settles with it. That settle doesn't endorse the held branch, so the shared passkey's pushed settle wins.
  const shared = await RecoveryPasskey.create();
  const clone = await RecoveryPasskey.create({ keyName: 'account passkey stranger' });
  const deviceQ = await vectorKey('account passkey device q');
  const deviceW = await vectorKey('account passkey device w');
  const verifier = new AccountKeyChainPush({ level: 'dev', relyingParties: POLICY });
  const held = await new PasskeyChain().byDevice(deviceQ, { op: 'remove-recovery', rpTag: shared.rpTag, credentialId: shared.credentialId });
  await held.byDevice(deviceQ, clone.listing());
  await held.byPasskey(clone, { op: 'settle', forkSeq: 4, discardedHash: 'cd'.repeat(32) });
  assert.equal(clone.rpTag, shared.rpTag);
  const pushed = await new PasskeyChain().byPasskey(shared, retire(deviceW));
  await pushed.byPasskey(shared, { op: 'settle', forkSeq: 4, discardedHash: await envelopeHash(held.envelopes[4]) });
  const result = await verifier.judge(held.envelopes, pushed.envelopes);
  assert.equal([result.result, result.forkSeq], ['Settled', 4]);
});

test('push: judges the bytes it was given, whatever the caller changes while it awaits', async () => {
  const pair = PUSH.pairs.find((item) => item.expect.result === 'Settled');
  const accepted = chain(pair.acceptedBase64);
  const pushed = chain(pair.pushedBase64);
  const judging = judge().judge(accepted, pushed);
  // Change both chains as soon as the judge yields: blank every envelope, and swap the arrays' contents.
  for (const envelope of [...accepted, ...pushed]) envelope.fill(0);
  pushed.length = 0;
  accepted.length = 0;
  assert.equal(actual(await judging), expected(pair.expect));
});

test('push: an over-long push is refused as TooManyEntries without one envelope being read', async () => {
  const limited = new AccountKeyChainPush({ level: 'dev', relyingParties: policyOf(PUSH), maximumEntries: 4 });
  const accepted = chain(PUSH.pairs[1].acceptedBase64);
  let reads = 0;
  const pushed = new Array(5).fill(new Uint8Array(1));
  Object.defineProperty(pushed, 0, { get: () => { reads++; return new Uint8Array(1); } });
  const result = await limited.judge(accepted, pushed);
  assert.equal([actual(result), reads], ['Refused TooManyEntries@-1', 0]);
});

test("push: copies the envelopes the array holds, not what its own iterator yields", async () => {
  const pair = PUSH.pairs[1];
  const accepted = chain(pair.acceptedBase64);
  const pushed = chain(pair.pushedBase64);
  pushed[Symbol.iterator] = function* iterate() {
    for (let i = 0; i < 3; i++) yield new Uint8Array(1);
  };
  assert.equal(actual(await judge().judge(accepted, pushed)), expected(pair.expect));
});
