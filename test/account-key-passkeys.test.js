// Holds passkey-signed account key chain entries (bam.js#42, bam.protocol#251) to bam.protocol's
// account-key-chain-passkeys vectors, the ones the C# AccountKeyChainVerifier and AccountKeyPasskeyCheck are held to, and
// to the rules the vectors don't reach: the settle entry, the relying-party policy, and the corners of a WebAuthn
// assertion's one form.
import {
  AccountKeyCodecError, AccountKeyRefusal, RelyingPartyPolicy, b64Decode, b64urlDecode, b64urlEncode, challengeFor, decodeAccountKeyEntry,
  decodeAccountKeyEnvelope, encodeAccountKeyEntry, encodeAccountKeyEnvelope, envelopeHash, fromHex, isSupportedRecoveryKey, rpTag, utf8,
  verifyAccountKeyChain,
} from '../src/index.js';
import { assert, test } from './support/harness.js';
import { PASSKEYS, POLICY, PUSH, PasskeyChain, RecoveryPasskey, coseKeyOf, policyOf, vectorKey } from './support/passkey.js';

const DEVICE_P = await vectorKey('account passkey device p'); // hardware, genesis
const DEVICE_Q = await vectorKey('account passkey device q'); // strongbox
const DEVICE_W = await vectorKey('account passkey device w'); // software
const REQUEST_W = await vectorKey('account passkey request w');
const STRANGER = await vectorKey('account passkey stranger');
const TAG = '1'.repeat(64);

const verifyAt = (envelopes, relyingParties = POLICY) => verifyAccountKeyChain(envelopes, { level: 'dev', relyingParties });
const refusal = (result) => (result.verified ? 'Verified' : `${result.code}@${result.seq}`);
const retire = (key) => ({ op: 'remove-device', fingerprint: key.fingerprint, reason: 'retired', compromisedSince: null });
const vectorChain = () => PASSKEYS.chain.map((item) => b64Decode(item.envelopeBase64));
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

// --- the vectors -------------------------------------------------------------------------------------------------

test('passkeys: the vector chain verifies to the vector state', async () => {
  const result = await verifyAt(vectorChain());
  assert.ok(result.verified, result.message);
  const { state } = result;
  const expected = PASSKEYS.state;
  assert.equal([state.accountId, state.level, state.headSeq, state.headHash], [PASSKEYS.accountId, expected.level, expected.headSeq, expected.headHash]);
  assert.equal([...state.devices.keys()].sort(), [...expected.currentDevices].sort());
  assert.equal(state.recoveries.map((recovery) => [recovery.rpTag, b64urlEncode(recovery.credentialId)]),
    expected.recoveries.map((recovery) => [recovery.rpTag, recovery.credentialBase64Url]));
  for (const item of expected.keyStatus) {
    const status = state.keyStatusAt(item.fingerprint);
    assert.equal([status.kind, status.role, status.addedSeq, status.reason, status.compromisedSince, status.removedSeq],
      [item.kind.toLowerCase(), item.role.toLowerCase(), item.addedSeq, item.reason?.toLowerCase() ?? null, item.compromisedSince, item.removedSeq], item.fingerprint);
  }
});

test('passkeys: each vector entry hashes and re-encodes as the vectors say', async () => {
  for (const item of PASSKEYS.chain) {
    const envelope = b64Decode(item.envelopeBase64);
    assert.equal(await envelopeHash(envelope), item.hash);
    const decoded = decodeAccountKeyEnvelope(envelope);
    assert.equal(encodeAccountKeyEnvelope(decoded), envelope);
    const entry = decodeAccountKeyEntry(decoded.payload);
    const signer = entry.signer.rpId ? `passkey:${entry.signer.rpId}:${b64urlEncode(entry.signer.credentialId)}` : entry.signer.deviceFingerprint;
    assert.equal([entry.seq, entry.operation.op, signer], [item.seq, item.op, item.signer]);
  }
});

test('passkeys: every refused vector chain is refused with its code at its seq', async () => {
  assert.equal(PASSKEYS.refusedChains.length, 29);
  for (const item of PASSKEYS.refusedChains) {
    assert.ok(Object.hasOwn(AccountKeyRefusal, item.refusal), item.refusal);
    assert.equal(refusal(await verifyAt(item.envelopesBase64.map(b64Decode))), `${item.refusal}@${item.seq}`, item.name);
  }
});

test('passkeys: the recovery tag and challenge are as the vectors say', async () => {
  const { recovery } = PASSKEYS;
  assert.equal(await rpTag(fromHex(recovery.saltHex), recovery.rpId), recovery.rpTag);
  assert.ok(isSupportedRecoveryKey(b64urlDecode(recovery.coseKeyBase64Url)));
  const payload = decodeAccountKeyEnvelope(vectorChain()[4]).payload;
  assert.equal(await challengeFor(payload), b64urlEncode(await sha256(payload)));
});

test('passkeys: without a relying-party policy every passkey entry is refused', async () => {
  const envelopes = vectorChain();
  assert.equal(refusal(await verifyAccountKeyChain(envelopes, { level: 'dev' })), 'RpIdNotAllowed@4');
  assert.equal(refusal(await verifyAccountKeyChain(envelopes.slice(0, 4), { level: 'dev' })), 'Verified');
});

// --- the settle entry --------------------------------------------------------------------------------------------

// seq 4 is a passkey's remove-device, so seq 5 can settle a fork at 1 to 4.
async function settleBase() {
  const passkey = await RecoveryPasskey.create();
  return { passkey, chain: await new PasskeyChain().byPasskey(passkey, retire(DEVICE_W)) };
}

test('settle: reads and writes its one spelling', async () => {
  const { passkey, chain } = await settleBase();
  const entry = await chain.entry({ op: 'settle', forkSeq: 3, discardedHash: 'ab'.repeat(32) }, passkey.signer());
  const payload = encodeAccountKeyEntry(entry);
  assert.ok(new TextDecoder().decode(payload).includes(`\nop:settle\nforkseq:3\ndiscarded:${'ab'.repeat(32)}\n`));
  assert.equal(decodeAccountKeyEntry(payload), entry);
});

test('settle: the codec refuses a settle out of its form', async () => {
  const { passkey, chain } = await settleBase();
  for (const [forkSeq, discardedHash] of [[0, 'ab'.repeat(32)], [1, 'AB'.repeat(32)], [1, 'ab'.repeat(31)], [true, 'ab'.repeat(32)], [-1, 'ab'.repeat(32)]]) {
    const entry = await chain.entry({ op: 'settle', forkSeq, discardedHash }, passkey.signer());
    assert.ok(assert.throws(() => encodeAccountKeyEntry(entry)) instanceof AccountKeyCodecError, `${forkSeq} ${discardedHash}`);
  }
  const good = new TextDecoder().decode(encodeAccountKeyEntry(await chain.entry({ op: 'settle', forkSeq: 1, discardedHash: 'ab'.repeat(32) }, passkey.signer())));
  for (const bad of ['forkseq:01\n', 'forkseq:+1\n', 'forkseq:0\n', 'forkseq:\n']) {
    assert.ok(assert.throws(() => decodeAccountKeyEntry(utf8(good.replace('forkseq:1\n', bad)))) instanceof AccountKeyCodecError, bad);
  }
});

test('settle: a passkey settles a fork before it and changes no keys', async () => {
  const { passkey, chain } = await settleBase();
  const before = (await verifyAt(chain.envelopes)).state;
  await chain.byPasskey(passkey, { op: 'settle', forkSeq: 3, discardedHash: 'cd'.repeat(32) });
  const after = await verifyAt(chain.envelopes);
  assert.ok(after.verified, after.message);
  assert.equal([...after.state.devices.keys()].sort(), [...before.devices.keys()].sort());
  assert.equal(after.state.recoveries.length, before.recoveries.length);
  assert.equal(after.state.headSeq, 5);
});

test('settle: refused at or after its own seq, or discarding its own entry', async () => {
  const { passkey, chain } = await settleBase();
  const own = (await verifyAt(chain.envelopes)).state.hashAt(2);
  for (const [forkSeq, discardedHash] of [[5, 'cd'.repeat(32)], [6, 'cd'.repeat(32)], [2, own]]) {
    const forked = await new PasskeyChain().byPasskey(passkey, retire(DEVICE_W));
    await forked.byPasskey(passkey, { op: 'settle', forkSeq, discardedHash });
    assert.equal(refusal(await verifyAt(forked.envelopes)), 'BadSettle@5', `${forkSeq}`);
  }
});

test('settle: a device key may not sign one', async () => {
  const { chain } = await settleBase();
  await chain.byDevice(DEVICE_P, { op: 'settle', forkSeq: 3, discardedHash: 'cd'.repeat(32) });
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'BadSettle@5');
});

// --- what a passkey may sign -------------------------------------------------------------------------------------

test('passkey: removes a device at once and marks a removed one compromised', async () => {
  const passkey = await RecoveryPasskey.create();
  const chain = await new PasskeyChain().byPasskey(passkey, retire(DEVICE_W));
  await chain.byPasskey(passkey, { op: 'mark-compromised', fingerprint: DEVICE_W.fingerprint, since: 1_700_000_000 });
  const status = (await verifyAt(chain.envelopes)).state.keyStatusAt(DEVICE_W.fingerprint);
  assert.equal([status.kind, status.reason, status.compromisedSince, status.removedSeq], ['removed', 'compromised', 1_700_000_000, 4]);
});

test('passkey: mark-compromised only tightens, without D8', async () => {
  const passkey = await RecoveryPasskey.create();
  const chain = await new PasskeyChain().byDevice(DEVICE_W, { op: 'remove-device', fingerprint: DEVICE_W.fingerprint, reason: 'compromised', compromisedSince: 1_700_000_000 });
  await chain.byPasskey(passkey, { op: 'mark-compromised', fingerprint: DEVICE_W.fingerprint, since: 1_700_000_000 });
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'WouldLoosenRemoval@5');
});

test('passkey: may not remove the last current device, nor one that is not current', async () => {
  const passkey = await RecoveryPasskey.create();
  const chain = await new PasskeyChain().byPasskey(passkey, retire(DEVICE_W));
  await chain.byPasskey(passkey, retire(DEVICE_Q));
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'Verified');
  await chain.byPasskey(passkey, retire(DEVICE_P));
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'PasskeyCannotRemoveLastDevice@6');
  const stranger = await new PasskeyChain().byPasskey(passkey, retire(STRANGER));
  assert.equal(refusal(await verifyAt(stranger.envelopes)), 'UnknownKey@4');
});

test('passkey: add-device and reset-devices wait for the delay rules', async () => {
  const passkey = await RecoveryPasskey.create();
  const device = { deviceSpki: STRANGER.spki, requestSpki: REQUEST_W.spki, name: 'Spare', protection: 'hardware' };
  const check = async (chain) => refusal(await verifyAt((await chain).envelopes));
  assert.equal(await check(new PasskeyChain().byPasskey(passkey, { op: 'reset-devices', device, cancelledSeq: 0 })), 'NotYetSupported@4');
  assert.equal(await check(new PasskeyChain().byPasskey(passkey, { op: 'add-device', device })), 'NotYetSupported@4');
  assert.equal(await check(new PasskeyChain().byDevice(DEVICE_P, { op: 'reset-devices', device, cancelledSeq: 0 })), 'NotYetSupported@4');
});

test('passkey: signs nothing else', async () => {
  const passkey = await RecoveryPasskey.create();
  for (const operation of [{ op: 'link', domainTag: TAG, handleTag: TAG, nonce: 'A'.repeat(16) },
    { op: 'remove-recovery', rpTag: passkey.rpTag, credentialId: passkey.credentialId }]) {
    const chain = await new PasskeyChain().byPasskey(passkey, operation);
    assert.equal(refusal(await verifyAt(chain.envelopes)), 'PasskeyCannotSign@4', operation.op);
  }
});

test('passkey: a removed recovery no longer signs', async () => {
  const passkey = await RecoveryPasskey.create();
  const chain = await new PasskeyChain().byDevice(DEVICE_P, { op: 'remove-recovery', rpTag: passkey.rpTag, credentialId: passkey.credentialId });
  await chain.byPasskey(passkey, retire(DEVICE_W));
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'UnknownRecovery@5');
});

test('passkey: a recovery listed twice under two salts signs under either', async () => {
  const second = await RecoveryPasskey.create({ salt: new Uint8Array(16).fill(7) });
  const chain = await new PasskeyChain().byDevice(DEVICE_P, second.listing());
  await chain.byPasskey(second, retire(DEVICE_W));
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'Verified');
});

test('passkey: a passkey-signed genesis is refused', async () => {
  const passkey = await RecoveryPasskey.create();
  const genesis = decodeAccountKeyEntry(decodeAccountKeyEnvelope(vectorChain()[0]).payload);
  const envelope = await passkey.envelope({ accountId: PASSKEYS.accountId, seq: 0, prev: '', operation: genesis.operation, signer: passkey.signer() });
  assert.equal(refusal(await verifyAt([envelope])), 'PasskeyCannotSign@0');
});

// --- the assertion's one form ------------------------------------------------------------------------------------

async function bent(bend) {
  const passkey = await RecoveryPasskey.create();
  return refusal(await verifyAt((await new PasskeyChain().byPasskey(passkey, retire(DEVICE_W), bend)).envelopes));
}

// clientDataJSON with the right challenge, then `rest` inside the object (or a whole replacement).
async function clientJson(build) {
  const passkey = await RecoveryPasskey.create();
  const entry = await new PasskeyChain().entry(retire(DEVICE_W), passkey.signer());
  const challenge = await challengeFor(encodeAccountKeyEntry(entry));
  return utf8(build(`"type":"webauthn.get","challenge":"${challenge}","origin":"https://dev.whoiam.is"`));
}

test('assertion: accepts the browser form, extra members and an extension map', async () => {
  assert.equal(await bent({ clientData: { other_keys_can_be_added_here: 'do not compare clientDataJSON' } }), 'Verified');
  assert.equal(await bent({ clientData: { crossOrigin: null } }), 'Verified');
  const header = [...await sha256(utf8('whoiam.is')), 0x85, 0, 0, 0, 0];
  assert.equal(await bent({ authenticatorData: Uint8Array.from([...header, 0xa1, 0x01, 0x02]) }), 'Verified');
  assert.equal(await bent({ clientData: { n: { json: '1e300' }, s: ' ' } }), 'Verified');
});

test('assertion: refuses clientDataJSON out of its form', async () => {
  const cases = [
    ['an array', utf8('[]')],
    ['trailing text', await clientJson((body) => `{${body}} x`)],
    ['NaN', await clientJson((body) => `{${body},"n":NaN}`)],
    ['Infinity', await clientJson((body) => `{${body},"n":-Infinity}`)],
    ['a repeated member', await clientJson((body) => `{${body},"type":"webauthn.get"}`)],
    ['a repeated member in a nested object', await clientJson((body) => `{${body},"x":{"a":1,"a":1}}`)],
    ['too deep', await clientJson((body) => `{${body},"x":${'['.repeat(64)}${']'.repeat(64)}}`)],
    ['a lone surrogate member name', await clientJson((body) => `{${body},"\\ud800":1}`)],
    ['a byte order mark', Uint8Array.from([0xef, 0xbb, 0xbf, ...await clientJson((body) => `{${body}}`)])],
    ['a raw control character', await clientJson((body) => `{${body},"x":"a\tb"}`)],
    ['a bad escape', await clientJson((body) => `{${body},"x":"\\q"}`)],
    ['a short unicode escape', await clientJson((body) => `{${body},"x":"\\u12"}`)],
    ['a leading zero', await clientJson((body) => `{${body},"n":01}`)],
    ['a trailing comma', await clientJson((body) => `{${body},}`)],
    ['single quotes', await clientJson((body) => `{${body},'x':1}`)],
    ['not UTF-8', Uint8Array.from([...await clientJson((body) => `{${body},"x":"`), 0xff, 0x22, 0x7d])],
  ];
  for (const [name, clientData] of cases) assert.equal(await bent({ clientData }), 'BadAssertion@4', name);
  for (const [name, clientData] of [
    ['crossOrigin as text', { crossOrigin: 'false' }], ['crossOrigin true', { crossOrigin: true }], ['an empty origin', { origin: '' }],
    ['no type', { type: undefined }], ['a numeric challenge', { challenge: 7 }], ['another challenge', { challenge: 'x' }],
    ['the create type', { type: 'webauthn.create' }],
  ]) {
    assert.equal(await bent({ clientData }), 'BadAssertion@4', name);
  }
});

test("assertion: holds integers to Newtonsoft's 380 characters, sign included", async () => {
  assert.equal(await bent({ clientData: { n: { json: '9'.repeat(380) } } }), 'Verified');
  assert.equal(await bent({ clientData: { n: { json: '-' + '9'.repeat(379) } } }), 'Verified');
  assert.equal(await bent({ clientData: { n: { json: '9'.repeat(381) } } }), 'BadAssertion@4');
  assert.equal(await bent({ clientData: { n: { json: '-' + '9'.repeat(380) } } }), 'BadAssertion@4');
  assert.equal(await bent({ clientData: { n: { json: `[1,{"m":${'9'.repeat(381)}}]` } } }), 'BadAssertion@4');
  // A fraction or an exponent makes it a float, which has no such limit.
  assert.equal(await bent({ clientData: { n: { json: '9'.repeat(400) + '.5' } } }), 'Verified');
});

test('assertion: an integer never passes for a string or a boolean', async () => {
  assert.equal(await bent({ clientData: { type: 7 } }), 'BadAssertion@4');
  assert.equal(await bent({ clientData: { crossOrigin: 0 } }), 'BadAssertion@4');
});

test('assertion: accepts sixty-four nested containers', async () => {
  const nested = await clientJson((body) => `{${body},"x":${'['.repeat(63)}${']'.repeat(63)}}`);
  assert.equal(await bent({ clientData: nested }), 'Verified');
});

test('assertion: refuses authenticatorData out of its form', async () => {
  const header = [...await sha256(utf8('whoiam.is'))];
  for (const [name, data] of [
    ['short', [...header, 0x05, 0, 0, 0]],
    ['trailing bytes', [...header, 0x05, 0, 0, 0, 0, 0]],
    ['attested credential', [...header, 0x45, 0, 0, 0, 0]],
    ['ED with nothing after', [...header, 0x85, 0, 0, 0, 0]],
    ['ED with two items', [...header, 0x85, 0, 0, 0, 0, 0xa0, 0xa0]],
    ['ED with a tagged map', [...header, 0x85, 0, 0, 0, 0, 0xc1, 0xa0]],
    ['no user verification', [...header, 0x01, 0, 0, 0, 0]],
    ['no user presence', [...header, 0x04, 0, 0, 0, 0]],
    ['another RP id hash', [...await sha256(utf8('evil.example')), 0x05, 0, 0, 0, 0]],
  ]) {
    assert.equal(await bent({ authenticatorData: Uint8Array.from(data) }), 'BadAssertion@4', name);
  }
});

test('assertion: the origin is checked only after the client data form', async () => {
  assert.equal(await bent({ clientData: { origin: 'https://evil.example' } }), 'OriginNotAllowed@4');
  assert.equal(await bent({ clientData: { origin: 'https://evil.example', type: 'webauthn.create' } }), 'BadAssertion@4');
});

test('assertion: the envelope and signer agree on the RP id, and the salt gives the listed rptag', async () => {
  assert.equal(await bent({ rpId: 'other.example' }), 'BadAssertion@4');
  assert.equal(await bent({ salt: new Uint8Array(16).fill(1) }), 'RpTagMismatch@4');
  const elsewhere = await RecoveryPasskey.create({ rpId: 'other.example' });
  const chain = await new PasskeyChain().byPasskey(elsewhere, retire(DEVICE_W));
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'RpIdNotAllowed@4');
});

// --- the recovery listing ----------------------------------------------------------------------------------------

test('recovery: a Software device key changes no recovery', async () => {
  const passkey = await RecoveryPasskey.create({ salt: new Uint8Array(16).fill(9) });
  const added = await new PasskeyChain().byDevice(DEVICE_W, passkey.listing());
  assert.equal(refusal(await verifyAt(added.envelopes)), 'SoftwareKeyCannotChangeRecovery@4');
  const listed = await RecoveryPasskey.create();
  const removed = await new PasskeyChain().byDevice(DEVICE_W, { op: 'remove-recovery', rpTag: listed.rpTag, credentialId: listed.credentialId });
  assert.equal(refusal(await verifyAt(removed.envelopes)), 'SoftwareKeyCannotChangeRecovery@4');
});

test('recovery: only an ES256 key on the curve is listed', async () => {
  const passkey = await RecoveryPasskey.create({ salt: new Uint8Array(16).fill(9) });
  const good = coseKeyOf(passkey.key.point);
  const offCurve = Uint8Array.from([...good.subarray(0, -1), good.at(-1) ^ 1]);
  const es384Label = Uint8Array.from([...good.subarray(0, 3), 0x38, 0x22, ...good.subarray(4)]);
  assert.ok(isSupportedRecoveryKey(good));
  assert.ok(!isSupportedRecoveryKey(offCurve), 'off the curve');
  assert.ok(!isSupportedRecoveryKey(es384Label), 'an ES384 label on a P-256 point');
  assert.ok(!isSupportedRecoveryKey(null));
  const chain = await new PasskeyChain().byDevice(DEVICE_P, { ...passkey.listing(), coseKey: offCurve });
  assert.equal(refusal(await verifyAt(chain.envelopes)), 'UnsupportedRecoveryKey@4');
});

// --- the relying-party policy ------------------------------------------------------------------------------------

test('policy: allows only its RP ids and their origins', () => {
  assert.ok(POLICY.allowsRpId('whoiam.is'));
  assert.ok(!POLICY.allowsRpId('dev.whoiam.is'));
  assert.ok(POLICY.allowsOrigin('whoiam.is', 'https://dev.whoiam.is'));
  assert.ok(!POLICY.allowsOrigin('whoiam.is', 'https://whoiam.is'));
  assert.ok(!POLICY.allowsOrigin('other.example', 'https://dev.whoiam.is'));
  assert.ok(!POLICY.allowsRpId('constructor') && !POLICY.allowsOrigin('whoiam.is', 'has'));
  assert.ok(!RelyingPartyPolicy.NONE.allowsRpId('whoiam.is'));
});

test('policy: refuses entries out of form', () => {
  for (const [level, entries] of [
    ['staging', []],
    ['dev', [{ rpId: 'WhoIAm.is', origins: ['https://dev.whoiam.is'] }]],
    ['dev', [{ rpId: 'whoiam.is', origins: [] }]],
    ['dev', [{ rpId: 'whoiam.is' }]],
    ['dev', [{ rpId: 'whoiam.is', origins: 'https://dev.whoiam.is' }]],
    ['dev', [{ rpId: 'whoiam.is', origins: 7 }]],
    ['dev', [{ rpId: 'whoiam.is', origins: [' '] }]],
    ['dev', [{ rpId: 'whoiam.is', origins: ['　'] }]],
    ['dev', [{ rpId: 'whoiam.is', origins: [7] }]],
    ['dev', [{ rpId: 'whoiam.is', origins: ['https://a'] }, { rpId: 'whoiam.is', origins: ['https://b'] }]],
  ]) {
    assert.ok(assert.throws(() => RelyingPartyPolicy.forLevel(level, entries)) instanceof RangeError, JSON.stringify([level, entries]));
  }
});

test('policy: is made only for a level, or is NONE', () => {
  assert.ok(assert.throws(() => new RelyingPartyPolicy(undefined, null, new Map([['whoiam.is', new Set(['https://dev.whoiam.is'])]]))) instanceof TypeError);
  assert.ok(assert.throws(() => new RelyingPartyPolicy(Symbol('relying party policy'), 'dev', new Map())) instanceof TypeError);
  assert.throws(() => {
    POLICY.level = null;
  });
  assert.equal(POLICY.level, 'dev');
  assert.equal(RelyingPartyPolicy.NONE.level, null);
  assert.throws(() => {
    RelyingPartyPolicy.NONE = POLICY;
  });
  assert.equal(RelyingPartyPolicy.NONE.level, null);
});

test('policy: the verifier refuses a policy for another level, or something else', async () => {
  const prod = RelyingPartyPolicy.forLevel('prod', [{ rpId: 'whoiam.is', origins: ['https://whoiam.is'] }]);
  assert.ok((await assert.rejects(verifyAccountKeyChain(vectorChain(), { level: 'dev', relyingParties: prod }))) instanceof RangeError);
  assert.ok((await assert.rejects(verifyAccountKeyChain(vectorChain(), { level: 'dev', relyingParties: 'whoiam.is' }))) instanceof TypeError);
  assert.equal(refusal(await verifyAccountKeyChain(vectorChain(), { level: 'dev', relyingParties: RelyingPartyPolicy.NONE })), 'RpIdNotAllowed@4');
});

// --- the push vectors' chains ------------------------------------------------------------------------------------

test("push vectors: every chain verifies on its own, and each refused chain's settle is refused where the file says", async () => {
  const policy = policyOf(PUSH);
  for (const pair of PUSH.pairs) {
    for (const side of ['acceptedBase64', 'pushedBase64']) {
      if (pair[side].length === 0) continue;
      assert.equal(refusal(await verifyAt(pair[side].map(b64Decode), policy)), 'Verified', `${pair.name} ${side}`);
    }
  }
  assert.equal(PUSH.refusedChains.length, 4);
  for (const item of PUSH.refusedChains) {
    assert.equal(refusal(await verifyAt(item.envelopesBase64.map(b64Decode), policy)), `${item.refusal}@${item.seq}`, item.name);
  }
});
