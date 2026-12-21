// Holds the push judge (bam.js#41, bam.protocol#252) to bam.protocol's account-key-chain-push vectors, the ones the C#
// AccountKeyChainPush is held to, and to what they don't reach: a broken accepted chain, a refused push, the inputs,
// and the settle's fork seq.
import { AccountKeyChainPush, AccountKeyPushResult, b64Decode, envelopeHash } from '../src/index.js';
import { assert, test } from './support/harness.js';
import { PASSKEYS, POLICY, PUSH, PasskeyChain, RecoveryPasskey, policyOf, vectorKey } from './support/passkey.js';

const PAIRS = 25;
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
