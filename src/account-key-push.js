// What a domain does with an account key chain pushed to it, judged against the chain it already accepted (bam.protocol's
// spec/account-key-chain.md, "Pushing a chain"; D4, threeheadz-tracker#45; bam.protocol#252). This mirrors
// bam.protocol's C# AccountKeyChainPush and AccountKeyPushResult.
//
// The pushed chain must verify from genesis on its own. Then, by where the two first differ:
// - nowhere: AlreadyHeld, Extended or Behind, by length;
// - at seq f, in this order: Fork when the accepted chain carries, at or after f, any settle by a recovery listed before
//   f (the first settle wins); Settled when the pushed chain carries a settle naming f and the held entry's hash, signed
//   by a recovery listed before f that its branch didn't add or remove again between f and that settle;
//   ConflictBelowHead when the pushed entry at f was signed by a device key the accepted chain removed; else Fork.
//
// A recovery is named by its rptag and credential id together. A credential id alone is public: a stolen device can list
// it again under a fresh salt with its own key. A fork at seq 0 (no shared genesis) is never settled.
import { accountKeyChainOptions, decodeAccountKeyEntry, decodeAccountKeyEnvelope, snapshot, verifyAccountKeyChain } from './account-key-chain.js';
import { b64urlEncode } from './encoding.js';
import { rpTag } from './webauthn.js';

/** The results of judging a push. A result is { result, accepted, ...fields }; accepted is true only for Extended and Settled. */
export const AccountKeyPushResult = Object.freeze({
  Extended: 'Extended',
  AlreadyHeld: 'AlreadyHeld',
  Behind: 'Behind',
  Refused: 'Refused',
  ConflictBelowHead: 'ConflictBelowHead',
  Fork: 'Fork',
  Settled: 'Settled',
});

const result = (name, fields = {}) => Object.freeze({
  result: name, accepted: name === AccountKeyPushResult.Extended || name === AccountKeyPushResult.Settled, ...fields,
});

/**
 * Judges chains pushed to a domain, verifying them with the domain's verifier options: { level, maximumEntries,
 * maximumEnvelopeBytes, relyingParties }. Settling a fork needs the relying parties, since a settle is passkey-signed.
 */
export class AccountKeyChainPush {
  #options;

  /** Throws as {@link accountKeyChainOptions} does for options out of range. */
  constructor(options) {
    this.#options = accountKeyChainOptions(options);
  }

  /**
   * Judges `pushed` against `accepted`, each an array of encoded envelopes, genesis first; `accepted` is empty when the
   * domain holds none. Resolves to one of:
   * - { result: 'Refused', code, seq, message }: the push doesn't verify on its own;
   * - { result: 'Extended', state, firstNewSeq }, { result: 'AlreadyHeld' } or { result: 'Behind' };
   * - { result: 'Fork', forkSeq, heldBranch, pushedBranch }, { result: 'Settled', state, forkSeq, discardedBranch } or
   *   { result: 'ConflictBelowHead', seq, envelopeHash, signer }, the branches being envelope hashes from forkSeq on.
   *
   * A bad push never rejects. Rejects with a RangeError when `accepted` is non-empty and doesn't verify: the domain's own
   * record is broken, which no push can be judged against, and the host has to repair it.
   */
  async judge(acceptedGiven, pushedGiven) {
    if (!Array.isArray(acceptedGiven)) throw new TypeError('The accepted chain is an array of envelopes.');
    // Judge copies: the result describes these bytes, whatever the caller does to its arrays while this awaits.
    // A chain over maximumEntries comes back uncopied, for the verifier to refuse (pushed) or the judge to throw (accepted).
    const accepted = snapshot(acceptedGiven, this.#options);
    const pushed = snapshot(pushedGiven, this.#options);
    const offered = await verifyAccountKeyChain(pushed, this.#options);
    if (!offered.verified) return result(AccountKeyPushResult.Refused, { code: offered.code, seq: offered.seq, message: offered.message });
    const pushedState = offered.state;
    if (accepted.length === 0) return result(AccountKeyPushResult.Extended, { state: pushedState, firstNewSeq: 0 });
    const held = await verifyAccountKeyChain(accepted, this.#options);
    if (!held.verified) throw new RangeError("The accepted chain doesn't verify.");
    const acceptedState = held.state;

    const heldCount = acceptedState.headSeq + 1;
    const pushedCount = pushedState.headSeq + 1;
    let forkSeq = -1;
    for (let seq = 0; seq < Math.min(heldCount, pushedCount); seq++) {
      if (acceptedState.hashAt(seq) !== pushedState.hashAt(seq)) {
        forkSeq = seq;
        break;
      }
    }
    if (forkSeq < 0) {
      if (pushedCount === heldCount) return result(AccountKeyPushResult.AlreadyHeld);
      if (pushedCount > heldCount) return result(AccountKeyPushResult.Extended, { state: pushedState, firstNewSeq: heldCount });
      return result(AccountKeyPushResult.Behind);
    }

    const heldBranch = branch(acceptedState, forkSeq);
    const pushedBranch = branch(pushedState, forkSeq);
    // The entries below f are shared, so the recoveries listed before the fork are the same on both branches.
    const listed = forkSeq === 0 ? [] : (await verifyAccountKeyChain(accepted.slice(0, forkSeq), this.#options)).state.recoveries;

    // The first settle wins: any settle in the accepted chain after f, by a recovery listed before f, endorses the
    // accepted branch, whichever fork it names.
    if (await settlesAfter(accepted, listed, forkSeq, () => true)) {
      return result(AccountKeyPushResult.Fork, { forkSeq, heldBranch, pushedBranch });
    }

    // A settle is checked before ConflictBelowHead: the settling passkey was listed before the fork, which a thief
    // holding a removed device doesn't hold.
    const discarded = acceptedState.hashAt(forkSeq);
    if (await settlesAfter(pushed, listed, forkSeq, (settle) => BigInt(settle.forkSeq) === BigInt(forkSeq) && settle.discardedHash === discarded)) {
      return result(AccountKeyPushResult.Settled, { state: pushedState, forkSeq, discardedBranch: heldBranch });
    }

    const signer = entryOf(pushed[forkSeq]).signer;
    if (signer.deviceFingerprint !== undefined && acceptedState.keyStatusAt(signer.deviceFingerprint).kind === 'removed') {
      return result(AccountKeyPushResult.ConflictBelowHead, { seq: forkSeq, envelopeHash: pushedState.hashAt(forkSeq), signer: signer.deviceFingerprint });
    }
    return result(AccountKeyPushResult.Fork, { forkSeq, heldBranch, pushedBranch });
  }
}

// Whether `carrier`, a chain that verified, carries at or after forkSeq a matching settle signed by a recovery listed
// before the fork whose listing its branch hasn't touched since. One pass, decoding only.
async function settlesAfter(carrier, listedBeforeFork, forkSeq, matches) {
  if (listedBeforeFork.length === 0) return false;
  const listed = new Set(listedBeforeFork.map((recovery) => recoveryName(recovery.rpTag, recovery.credentialId)));
  const touched = new Set();
  for (const encoded of carrier.slice(forkSeq)) {
    const envelope = decodeAccountKeyEnvelope(encoded);
    const { operation, signer } = decodeAccountKeyEntry(envelope.payload);
    if (operation.op === 'add-recovery' || operation.op === 'remove-recovery') {
      touched.add(recoveryName(operation.rpTag, operation.credentialId));
      continue;
    }
    if (operation.op !== 'settle' || !matches(operation) || signer.rpId === undefined || !envelope.salt || !envelope.rpId) continue;
    const name = recoveryName(await rpTag(envelope.salt, envelope.rpId), signer.credentialId);
    if (listed.has(name) && !touched.has(name)) return true;
  }
  return false;
}

function recoveryName(tag, credentialId) {
  return tag + ':' + b64urlEncode(credentialId);
}

function branch(state, forkSeq) {
  const hashes = [];
  for (let seq = forkSeq; seq <= state.headSeq; seq++) hashes.push(state.hashAt(seq));
  return Object.freeze(hashes);
}

// Only called on envelopes of a chain that verified, so both decodes succeed.
function entryOf(encoded) {
  return decodeAccountKeyEntry(decodeAccountKeyEnvelope(encoded).payload);
}
