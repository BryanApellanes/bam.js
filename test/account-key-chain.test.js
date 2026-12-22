// Holds the account key chain verifier (bam.js#36) to bam.protocol's account-key-chain.json, the file the C#
// AccountKeyChainVerifier is held to and that spec/vectors/tools/generate.py writes independently of both.
import {
  AccountKeyCodecError, AccountKeyRefusal, ChainRefResolution, MemoryActorKeyStore, SignatureKind, b64Decode, b64urlDecode,
  b64urlEncode, canonicalizeSignature, decodeAccountKeyEntry, decodeAccountKeyEnvelope, decodeChainRef, encodeAccountKeyEntry,
  encodeAccountKeyEnvelope, envelopeHash, fromHex, toHex, utf8, verifyAccountKeyChain,
} from '../src/index.js';
import { assert, readVector, test } from './support/harness.js';

const vectors = await readVector('account-key-chain.json');
const KEYS = Object.fromEntries(vectors.keys.map((key) => [key.name, key]));
const chain = () => vectors.chain.map((entry) => b64Decode(entry.envelopeBase64));
const lower = (value) => (value === null || value === 'None' ? null : value.toLowerCase());

/** A key store for a vector key: its private scalar, and the public point from the end of its SubjectPublicKeyInfo. */
function keyStore(name) {
  const key = KEYS[name];
  const point = b64urlDecode(key.spkiBase64Url).subarray(-64);
  return MemoryActorKeyStore.fromJwk({
    kty: 'EC', crv: 'P-256', d: b64urlEncode(fromHex(key.privateScalarHex)), x: b64urlEncode(point.subarray(0, 32)), y: b64urlEncode(point.subarray(32)),
  });
}

/** Signs an entry with a vector key and envelopes it, the way a writer does. */
async function signed(entry, keyName) {
  const payload = encodeAccountKeyEntry(entry);
  const signature = canonicalizeSignature(await (await keyStore(keyName)).sign(payload));
  return encodeAccountKeyEnvelope({ kind: SignatureKind.Der, payload, signature });
}

/** The next entry after the vector chain's head, signed by device b (the one current device). */
async function nextEntry(operation, keyName = 'account device b') {
  return signed({
    accountId: vectors.accountId, seq: vectors.chain.length, prev: vectors.state.headHash, operation,
    signer: { deviceFingerprint: KEYS[keyName].fingerprint },
  }, keyName);
}

test('account key chain: the vector chain verifies to the vector state', async () => {
  const result = await verifyAccountKeyChain(chain(), { level: 'dev' });
  assert.equal([result.verified, result.code], [true, undefined], result.message);
  const state = result.state;
  const expected = vectors.state;
  assert.equal([state.accountId, state.level, state.headSeq, state.headHash], [vectors.accountId, expected.level, expected.headSeq, expected.headHash]);
  assert.equal([...state.devices.keys()].sort(), [...expected.currentDevices].sort());
  assert.equal(state.recoveries.map((recovery) => [recovery.rpTag, b64urlEncode(recovery.credentialId)]),
    expected.recoveries.map((recovery) => [recovery.rpTag, recovery.credentialBase64Url]));
  assert.equal([...state.links.keys()].sort(), [...expected.linkedDomainTags].sort());
  for (const status of expected.keyStatus) {
    assert.equal(state.keyStatusAt(status.fingerprint), {
      kind: status.kind.toLowerCase(), role: lower(status.role), addedSeq: status.addedSeq, reason: lower(status.reason),
      compromisedSince: status.compromisedSince, removedSeq: status.removedSeq,
    }, status.fingerprint);
  }
  vectors.chain.forEach((entry) => assert.equal(state.hashAt(entry.seq), entry.hash, `hash at ${entry.seq}`));
  assert.equal([state.hashAt(-1), state.hashAt(10), state.hashAt(10n), state.hashAt(1.5)], [null, null, null, null]);
  assert.equal(state.deviceListedAt(4).deviceFingerprint, KEYS['account device s'].fingerprint);
  assert.equal([state.deviceListedAt(2), state.deviceListedAt(99)], [null, null]);
  assert.equal(Object.isFrozen(state.deviceListedAt(0)), true);
});

test("account key chain: a state hands out its own copies of key bytes, so a caller's write stays with the caller (bam.js#49)", async () => {
  const { state } = await verifyAccountKeyChain(chain(), { level: 'dev' });
  const recovery = state.recoveries[0];
  const [credentialId, coseKey] = [new Uint8Array(recovery.credentialId), new Uint8Array(recovery.coseKey)];
  recovery.credentialId.fill(0);
  recovery.coseKey.fill(0);
  const device = [...state.devices.values()][0];
  const spki = new Uint8Array(device.key.deviceSpki);
  device.key.deviceSpki.fill(0);
  const listed = new Uint8Array(state.deviceListedAt(0).deviceSpki);
  state.deviceListedAt(0).deviceSpki.fill(0);
  assert.equal([state.recoveries[0].credentialId, state.recoveries[0].coseKey], [credentialId, coseKey]);
  assert.equal([...state.devices.values()][0].key.deviceSpki, spki);
  assert.equal(state.deviceListedAt(0).deviceSpki, listed);
  assert.equal([Object.isFrozen(recovery), Object.isFrozen(device), Object.isFrozen(device.key)], [true, true, true]);
});

test('account key chain: each vector entry decodes, re-encodes to its bytes, and hashes to its hash', async () => {
  for (const vector of vectors.chain) {
    const encoded = b64Decode(vector.envelopeBase64);
    const envelope = decodeAccountKeyEnvelope(encoded);
    assert.equal(envelope.kind, SignatureKind.Der);
    assert.equal(new TextDecoder().decode(envelope.payload), vector.payloadText, `payload ${vector.seq}`);
    const entry = decodeAccountKeyEntry(envelope.payload);
    assert.equal([entry.seq, entry.operation.op, entry.signer.deviceFingerprint, entry.accountId], [vector.seq, vector.op, vector.signer, vectors.accountId]);
    assert.equal(encodeAccountKeyEntry(entry), envelope.payload, `entry ${vector.seq}`);
    assert.equal(encodeAccountKeyEnvelope(envelope), encoded, `envelope ${vector.seq}`);
    assert.equal(await envelopeHash(encoded), vector.hash, `hash ${vector.seq}`);
  }
  const removal = decodeAccountKeyEntry(decodeAccountKeyEnvelope(chain()[9]).payload).operation;
  assert.equal(removal, { op: 'remove-device', fingerprint: KEYS['account device s'].fingerprint, reason: 'compromised', compromisedSince: 1764547200 });
});

test('account key chain: every refused vector chain is refused with its code at its seq', async () => {
  for (const vector of vectors.refusedChains) {
    const result = await verifyAccountKeyChain(vector.envelopesBase64.map(b64Decode), { level: 'dev' });
    assert.equal([result.verified, result.code, result.seq], [false, vector.refusal, vector.seq], `${vector.name}: ${result.message}`);
  }
  assert.equal(vectors.refusedChains.length, 19);
});

test('account key chain: every malformed payload is refused by the codec, and as MalformedEntry by the verifier', async () => {
  const signature = decodeAccountKeyEnvelope(chain()[0]).signature;
  for (const vector of vectors.malformedPayloads) {
    const payload = utf8(vector.payloadText);
    const error = assert.throws(() => decodeAccountKeyEntry(payload), vector.name);
    assert.equal(error instanceof AccountKeyCodecError, true, `${vector.name}: ${error}`);
    const result = await verifyAccountKeyChain([encodeAccountKeyEnvelope({ kind: SignatureKind.Der, payload, signature })], { level: 'dev' });
    assert.equal([result.code, result.seq], [AccountKeyRefusal.MalformedEntry, 0], vector.name);
  }
  assert.equal(vectors.malformedPayloads.length, 21);
});

test('account key chain: every malformed envelope is refused by the codec, and as MalformedEnvelope by the verifier', async () => {
  for (const vector of vectors.malformedEnvelopes) {
    const encoded = b64Decode(vector.envelopeBase64);
    assert.equal(assert.throws(() => decodeAccountKeyEnvelope(encoded), vector.name) instanceof AccountKeyCodecError, true, vector.name);
    const result = await verifyAccountKeyChain([encoded], { level: 'dev' });
    assert.equal([result.code, result.seq], [AccountKeyRefusal.MalformedEnvelope, 0], vector.name);
  }
  // At position 3, after three good entries.
  const result = await verifyAccountKeyChain([...chain().slice(0, 3), b64Decode(vectors.malformedEnvelopes[0].envelopeBase64)], { level: 'dev' });
  assert.equal([result.code, result.seq], [AccountKeyRefusal.MalformedEnvelope, 3]);
  assert.equal(vectors.malformedEnvelopes.length, 5);
});

test('account key chain: each chainRef reference resolves as listed, and each malformed one is refused', async () => {
  const { state } = await verifyAccountKeyChain(chain(), { level: 'dev' });
  for (const vector of vectors.chainRef.references) {
    const reference = decodeChainRef(fromHex(vector.derHex));
    assert.equal(reference, { accountId: vector.accountId, seq: vector.seq, envelopeHash: vector.envelopeHash }, vector.name);
    assert.equal(state.resolveChainRef(reference, vector.keyFingerprint, vector.role.toLowerCase()), ChainRefResolution[vector.resolution], vector.name);
  }
  for (const vector of vectors.chainRef.malformed) assert.equal(decodeChainRef(fromHex(vector.derHex)), null, vector.name);
  assert.equal([vectors.chainRef.references.length, vectors.chainRef.malformed.length], [10, 8]);
});

test('account key chain: the WebAuthn envelope decodes and re-encodes, and a device key may not use it', async () => {
  const vector = vectors.webAuthnEnvelope;
  const encoded = b64Decode(vector.envelopeBase64);
  const envelope = decodeAccountKeyEnvelope(encoded);
  assert.equal([envelope.kind, envelope.rpId, toHex(envelope.salt)], [SignatureKind.WebAuthn, vector.rpId, vector.saltHex]);
  assert.equal([envelope.authenticatorData, envelope.clientDataJson, envelope.signature],
    [b64Decode(vector.authenticatorDataBase64), b64Decode(vector.clientDataJsonBase64), b64Decode(vector.signatureBase64)]);
  assert.equal(new TextDecoder().decode(envelope.payload), vector.payloadText);
  assert.equal(encodeAccountKeyEnvelope(envelope), encoded);
  const result = await verifyAccountKeyChain([encoded], { level: 'dev' });
  assert.equal([result.code, result.seq], [AccountKeyRefusal.WrongSignatureKind, 0]);
  assert.throws(() => encodeAccountKeyEnvelope({ ...envelope, rpId: 'WhoIAm.is' }));
  assert.throws(() => encodeAccountKeyEnvelope({ ...envelope, salt: new Uint8Array(15) }));
});

test('account key chain: the level is required, and a chain of another level is refused at genesis', async () => {
  await assert.rejects(verifyAccountKeyChain(chain(), {}));
  await assert.rejects(verifyAccountKeyChain(chain(), { level: 'Dev' }));
  await assert.rejects(verifyAccountKeyChain(chain()));
  for (const level of ['test', 'prod']) {
    const result = await verifyAccountKeyChain(chain(), { level });
    assert.equal([result.code, result.seq], [AccountKeyRefusal.WrongLevel, 0], level);
  }
});

test('account key chain: whole-chain refusals report seq -1, and the host limits apply', async () => {
  assert.equal(await verifyAccountKeyChain([], { level: 'dev' }), { verified: false, code: AccountKeyRefusal.EmptyChain, seq: -1, message: 'The chain has no entries.' });
  const tooMany = await verifyAccountKeyChain(chain(), { level: 'dev', maximumEntries: 9 });
  assert.equal([tooMany.code, tooMany.seq], [AccountKeyRefusal.TooManyEntries, -1]);
  const large = chain();
  const tooLarge = await verifyAccountKeyChain(large, { level: 'dev', maximumEnvelopeBytes: large[0].length });
  assert.equal(tooLarge.verified, false);
  assert.equal(tooLarge.code, AccountKeyRefusal.EnvelopeTooLarge);
  assert.equal(tooLarge.seq, large.findIndex((envelope) => envelope.length > large[0].length));
  await assert.rejects(verifyAccountKeyChain(chain(), { level: 'dev', maximumEnvelopeBytes: 262145 }));
  await assert.rejects(verifyAccountKeyChain(chain(), { level: 'dev', maximumEntries: 0 }));
});

test('account key chain: a writer extends the chain with a canonical signature, and the verifier accepts it', async () => {
  const link = await nextEntry({ op: 'link', domainTag: 'ab'.repeat(32), handleTag: 'cd'.repeat(32), nonce: 'bm9uY2Vub25jZW5vbmNl' });
  const result = await verifyAccountKeyChain([...chain(), link], { level: 'dev' });
  assert.equal([result.verified, result.state?.headSeq, result.state?.links.size], [true, 10, 2], result.message);
  // A second link of the same domain is refused.
  const again = await signed({
    accountId: vectors.accountId, seq: 11, prev: await envelopeHash(link),
    operation: { op: 'link', domainTag: 'ab'.repeat(32), handleTag: 'ef'.repeat(32), nonce: 'bm9uY2Vub25jZW5vbmNl' },
    signer: { deviceFingerprint: KEYS['account device b'].fingerprint },
  }, 'account device b');
  const twice = await verifyAccountKeyChain([...chain(), link, again], { level: 'dev' });
  assert.equal([twice.code, twice.seq], [AccountKeyRefusal.DomainAlreadyLinked, 11]);
});

test('account key chain: canonicalizeSignature turns the high-S twin back into the low-S signature', async () => {
  const twin = vectors.refusedChains.find((vector) => vector.name.startsWith('the high-S twin'));
  const high = decodeAccountKeyEnvelope(b64Decode(twin.envelopesBase64[1])).signature;
  const low = decodeAccountKeyEnvelope(chain()[1]).signature;
  assert.notEqual(high, low);
  assert.equal(canonicalizeSignature(high), low);
  assert.equal(canonicalizeSignature(low), low);
  assert.throws(() => canonicalizeSignature(new Uint8Array(8)));
});

test('account key chain: holds a passkey signer to a WebAuthn envelope, and reset-devices waits for the delay rules', async () => {
  const passkey = encodeAccountKeyEnvelope({
    kind: SignatureKind.Der,
    payload: encodeAccountKeyEntry({
      accountId: vectors.accountId, seq: 10, prev: vectors.state.headHash, operation: { op: 'unlink', domainTag: vectors.state.linkedDomainTags[0] },
      signer: { rpId: 'whoiam.is', credentialId: b64urlDecode(vectors.state.recoveries[0].credentialBase64Url) },
    }),
    signature: decodeAccountKeyEnvelope(chain()[1]).signature,
  });
  const byPasskey = await verifyAccountKeyChain([...chain(), passkey], { level: 'dev' });
  assert.equal([byPasskey.code, byPasskey.seq], [AccountKeyRefusal.WrongSignatureKind, 10]);
  const genesis = decodeAccountKeyEntry(decodeAccountKeyEnvelope(chain()[0]).payload).operation.device;
  const reset = await nextEntry({ op: 'reset-devices', device: { ...genesis, name: 'Reset' }, cancelledSeq: 4 });
  const resetResult = await verifyAccountKeyChain([...chain(), reset], { level: 'dev' });
  assert.equal([resetResult.code, resetResult.seq], [AccountKeyRefusal.NotYetSupported, 10]);
});

test('account key chain: names count code points, and the codec refuses what it can\'t write in one spelling', async () => {
  const entry = decodeAccountKeyEntry(decodeAccountKeyEnvelope(chain()[0]).payload);
  const named = (name) => ({ ...entry, operation: { ...entry.operation, device: { ...entry.operation.device, name } } });
  // 64 emoji are 128 UTF-16 units and 256 bytes, and still a valid name.
  assert.equal(decodeAccountKeyEntry(encodeAccountKeyEntry(named('\u{1F511}'.repeat(64)))).operation.device.name, '\u{1F511}'.repeat(64));
  for (const name of ['', ' Laptop', 'Laptop\u00a0', '\u{1F511}'.repeat(65), 'Lap\uD800top', 'Lap\u2028top', 'Lap\ttop', 'Lap\u0085top']) {
    assert.equal(assert.throws(() => encodeAccountKeyEntry(named(name)), JSON.stringify(name)) instanceof AccountKeyCodecError, true);
  }
  // U+0085 is a control character, refused rather than read as a line break; so is a carriage return before a line feed.
  const text = new TextDecoder().decode(encodeAccountKeyEntry(entry));
  for (const variant of [text.replace('\nseq:', '\r\nseq:'), text.replace('\nseq:', '\u0085seq:'), '\ufeff' + text, text + '\n']) {
    assert.throws(() => decodeAccountKeyEntry(utf8(variant)), JSON.stringify(variant.slice(0, 30)));
  }
  assert.throws(() => decodeAccountKeyEntry(Uint8Array.of(0xff)));
});

test('account key chain: add-recovery checks its COSE_Key', async () => {
  const recovery = decodeAccountKeyEntry(decodeAccountKeyEnvelope(chain()[2]).payload);
  const withKey = (coseKey) => ({ ...recovery, operation: { ...recovery.operation, coseKey } });
  assert.equal(encodeAccountKeyEntry(withKey(recovery.operation.coseKey)), decodeAccountKeyEnvelope(chain()[2]).payload);
  const broken = [
    Uint8Array.of(0xa0), // an empty map: no kty
    Uint8Array.of(0x80), // an array
    Uint8Array.of(0xa1, 0x01, 0x02, 0x00), // trailing byte
    Uint8Array.of(0xa2, 0x01, 0x02, 0x01, 0x02), // a key written twice
    Uint8Array.of(0xbf, 0xff), // indefinite length
    recovery.operation.coseKey.subarray(0, recovery.operation.coseKey.length - 1), // cut short
  ];
  for (const coseKey of broken) {
    assert.equal(assert.throws(() => encodeAccountKeyEntry(withKey(coseKey)), toHex(coseKey)) instanceof AccountKeyCodecError, true);
  }
});

test('account key chain: verifies the bytes it was given, whatever the caller changes while it awaits', async () => {
  const envelopes = chain();
  const verifying = verifyAccountKeyChain(envelopes, { level: 'dev' });
  for (const envelope of envelopes) envelope.fill(0);
  envelopes.length = 1;
  const result = await verifying;
  assert.equal([result.verified, result.state?.headHash], [true, vectors.state.headHash], result.message);
});

test('account key chain: copies a Node Buffer envelope, which slice() would only view', async () => {
  if (typeof Buffer === 'undefined') return;
  const envelopes = chain().map((envelope) => Buffer.from(envelope));
  const verifying = verifyAccountKeyChain(envelopes, { level: 'dev' });
  for (const envelope of envelopes) envelope.fill(0);
  const result = await verifying;
  assert.equal([result.verified, result.state?.headHash], [true, vectors.state.headHash], result.message);
});

test('account key chain: an envelope over the limit when the call starts stays refused, even if it shrinks', async () => {
  if (typeof ArrayBuffer.prototype.resize !== 'function') return;
  const envelopes = chain();
  // The largest envelope after genesis sets the limit; it is checked only after the verifier's first await.
  const index = envelopes.slice(1).reduce((best, envelope, i) => (envelope.length > envelopes[best].length ? i + 1 : best), 1);
  const limit = envelopes[index].length;
  const buffer = new ArrayBuffer(limit + 10, { maxByteLength: limit + 10 });
  const tracking = new Uint8Array(buffer);
  tracking.set(envelopes[index]);
  envelopes[index] = tracking;
  const verifying = verifyAccountKeyChain(envelopes, { level: 'dev', maximumEnvelopeBytes: limit });
  buffer.resize(limit);
  const result = await verifying;
  assert.equal([result.code, result.seq], [AccountKeyRefusal.EnvelopeTooLarge, index]);
});
