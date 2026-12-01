// Holds bam.js to the known-answer vectors shared with the C# implementation and bam.py.
//
// The files in test/vectors are copied from bam.protocol's spec/vectors; test/vectors/SOURCE.md names the
// commit. tools/sync-vectors.mjs refreshes them.
import {
  MemoryActorKeyStore, ProofSigner, b64Decode, b64urlEncode, bodyDigest, canonicalOrigin, canonicalSpki, compose, decodeToken,
  derToRaw, encodeToken, fingerprintOf, fromHex, isOriginForm, isWellFormedNonce, rawToDer, splitTarget, toHex, tryCanonicalOrigin,
  utf8, verify, verifyToken,
} from '../src/index.js';
import { assert, jwkOf, readVector, test } from './support/harness.js';
import { judgeProof } from './support/standin.js';

const ALLOWED = ['sha256withecdsa'];
const FORMS = ['spkiNamedCurveBase64', 'spkiExplicitParametersBase64', 'spkiCompressedPointBase64'];

const keysDocument = await readVector('keys.json');
const KEYS = Object.fromEntries(keysDocument.keys.map((key) => [key.name, key]));
const publicKey = (name) => b64Decode(KEYS[name].spkiNamedCurveBase64);
const keyStore = (name) => MemoryActorKeyStore.fromJwk(jwkOf(KEYS[name]));
const lowered = (headers) => Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]));

test('keys: every encoding of a key has its one fingerprint', async () => {
  let checked = 0;
  for (const key of [...keysDocument.keys, ...keysDocument.publicOnly]) {
    for (const form of FORMS) {
      assert.equal(await fingerprintOf(b64Decode(key[form])), key.fingerprint, `${key.name} ${form}`);
      assert.equal(canonicalSpki(b64Decode(key[form])), b64Decode(key.spkiNamedCurveBase64), `${key.name} ${form}`);
      // The canonical form ends with the public point.
      assert.equal(toHex(canonicalSpki(b64Decode(key[form])).subarray(-65)), key.publicPointHex, `${key.name} ${form}`);
      checked += 1;
    }
  }
  assert.equal(checked, 12);
});

test('keys: reads the explicit form from PEM and refuses anything that is not this curve', async () => {
  const key = keysDocument.keys[0];
  const body = key.spkiExplicitParametersBase64;
  const pem = '-----BEGIN PUBLIC KEY-----\n' + body.match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----\n';
  assert.equal(await fingerprintOf(pem), key.fingerprint);
  const tampered = b64Decode(body);
  tampered[40] ^= 1;
  assert.throws(() => canonicalSpki(tampered));
  const p384 = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
  assert.throws(() => canonicalSpki(new Uint8Array(0)));
  const other = new Uint8Array(await crypto.subtle.exportKey('spki', p384.publicKey));
  assert.throws(() => canonicalSpki(other));
  const offCurve = b64Decode(key.spkiNamedCurveBase64);
  offCurve[offCurve.length - 1] ^= 1;
  assert.throws(() => canonicalSpki(offCurve), 'a point that is not on the curve');
  const badPrefix = b64Decode(key.spkiCompressedPointBase64);
  badPrefix[badPrefix.length - 33] = 4;
  assert.throws(() => canonicalSpki(badPrefix), 'a compressed point with a wrong first byte');
  assert.throws(() => canonicalSpki('-----BEGIN PUBLIC KEY-----\nnot base64\n-----END PUBLIC KEY-----'));
  assert.throws(() => canonicalSpki('not a key'));
});

test('keys: a private scalar gives its public key and fingerprint', async () => {
  for (const [name, key] of Object.entries(KEYS)) {
    const store = await keyStore(name);
    assert.equal(await store.fingerprint(), key.fingerprint, name);
    assert.equal(await fingerprintOf(store.publicKeyPem()), key.fingerprint, name);
    assert.equal(store.publicKey(), publicKey(name), name);
  }
});

test('canonical request: composes the recorded text', async () => {
  const document = await readVector('canonical-request.json');
  assert.ok(document.cases.length >= 9);
  for (const item of document.cases) {
    const body = fromHex(item.bodyHex);
    assert.equal(splitTarget(item.target), [item.path, item.query], item.name);
    assert.equal(await bodyDigest(body), item.bodySha256Hex, item.name);
    const text = await compose(item.method, item.target, item.timestamp, item.nonce, body);
    assert.equal(text, item.canonical, item.name);
    assert.equal(toHex(utf8(text)), item.canonicalUtf8Hex, item.name);
  }
});

test('canonical request: refuses the recorded targets', async () => {
  const document = await readVector('canonical-request.json');
  assert.ok(document.refusedTargets.length >= 6);
  for (const item of document.refusedTargets) {
    assert.equal(isOriginForm(item.target), false, item.name);
    assert.throws(() => splitTarget(item.target), item.name);
  }
});

test('canonical request: tells well-formed nonces from malformed ones', async () => {
  const document = await readVector('canonical-request.json');
  for (const nonce of document.wellFormedNonces) assert.ok(isWellFormedNonce(nonce), nonce);
  assert.ok(document.malformedNonces.length >= 8);
  for (const item of document.malformedNonces) assert.equal(isWellFormedNonce(item.nonce), false, item.name);
});

test('signatures: verifies each signature as recorded', async () => {
  const cases = [...(await readVector('signatures.json')).cases, ...(await readVector('csharp-produced.json')).signatures];
  assert.ok(cases.length >= 13);
  for (const item of cases) {
    const allowed = ALLOWED.includes((item.algorithm || 'SHA256WITHECDSA').toLowerCase());
    let verified = false;
    if (allowed) {
      let signature = null;
      try {
        signature = b64Decode(item.signatureBase64);
      } catch {
        signature = null;
      }
      verified = signature !== null && await verify(publicKey(item.key), utf8(item.text), signature);
    }
    assert.equal(verified, item.verifies, item.name);
  }
});

test('signatures: converts a signature between DER and raw', async () => {
  const cases = (await readVector('der-raw.json')).cases;
  assert.ok(cases.length >= 6);
  for (const item of cases) {
    assert.equal(toHex(derToRaw(fromHex(item.derHex))), item.rawHex, item.name);
    assert.equal(toHex(rawToDer(fromHex(item.rawHex))), item.derHex, item.name);
    // Raw is r then s, each 32 bytes.
    assert.equal(item.rawHex, item.rHex + item.sHex, item.name);
  }
});

test('signatures: refuses a raw signature of the wrong length and DER that is not a signature', () => {
  assert.throws(() => rawToDer(new Uint8Array(63).fill(1)));
  const good = fromHex('3006020101020101');
  assert.equal(toHex(derToRaw(good)), '00'.repeat(31) + '01' + '00'.repeat(31) + '01');
  for (const bad of ['', '3006020101020102ff', '3007020101020101', '3106020101020101', '3006030101020101',
    '3006020181020101', '300702020001020101', '30060200020101', '300702010102010100', '30080201010201010000']) {
    assert.throws(() => derToRaw(fromHex(bad)), bad);
  }
});

test('tokens: reads and verifies each recorded token', async () => {
  const cases = [...(await readVector('tokens.json')).cases, ...(await readVector('csharp-produced.json')).tokens];
  assert.ok(cases.length >= 6);
  for (const item of cases) {
    // A token is its signing input, a dot and the signature.
    assert.equal(item.token.slice(0, item.token.lastIndexOf('.')), item.signingInput, item.name);
    assert.ok(await verifyToken(item.token, publicKey(item.key)), item.name);
    assert.equal(decodeToken(item.token), item.claims, item.name);
  }
});

test('tokens: a recorded token is its header, payload and signature, each in base64url', async () => {
  for (const item of (await readVector('tokens.json')).cases) {
    const signingInput = b64urlEncode(utf8(item.headerJson)) + '.' + b64urlEncode(utf8(item.payloadJson));
    assert.equal(item.signingInput, signingInput, item.name);
    assert.equal(item.token, signingInput + '.' + b64urlEncode(fromHex(item.signatureDerHex)), item.name);
    assert.equal(JSON.parse(item.payloadJson), item.claims, item.name);
    assert.ok(await verify(publicKey(item.key), utf8(item.signingInput), fromHex(item.signatureDerHex)), item.name);
  }
});

test('tokens: a token has three parts, no more', async () => {
  const item = (await readVector('tokens.json')).cases[0];
  for (const extra of ['.', '.AA', '.' + item.token.split('.')[2]]) {
    assert.throws(() => decodeToken(item.token + extra), extra);
    assert.equal(await verifyToken(item.token + extra, publicKey(item.key)), false, extra);
  }
});

test('tokens: writes the recorded header, and tokens the recorded key verifies', async () => {
  for (const item of (await readVector('tokens.json')).cases) {
    const token = await encodeToken(item.claims, async (data) => (await keyStore(item.key)).sign(data));
    // The header is the same bytes everywhere. The payload is not: the C# host escapes some characters
    // that JSON.stringify leaves as they are, and both read back as the same claims.
    assert.equal(token.split('.')[0], item.signingInput.split('.')[0], item.name);
    assert.ok(await verifyToken(token, publicKey(item.key)), item.name);
    assert.equal(decodeToken(token), item.claims, item.name);
    assert.equal(await verifyToken(token, publicKey('other')), false, item.name);
  }
});

test('tokens: refuses each recorded bad token', async () => {
  const cases = (await readVector('tokens.json')).refused;
  assert.ok(cases.length >= 5);
  for (const item of cases) assert.equal(await verifyToken(item.token, publicKey(item.key)), false, item.name);
});

test('tokens: the unreadable tokens are signed, and are not read', async () => {
  const cases = (await readVector('tokens.json')).unreadable;
  assert.ok(cases.length >= 5);
  for (const item of cases) {
    assert.ok(await verifyToken(item.token, publicKey('actor')), item.name);
    assert.throws(() => decodeToken(item.token), item.name);
  }
});

test('request proofs: the stand-in host judges each request as the real host did', async () => {
  let checked = 0;
  const recorded = await readVector('request-proof.json');
  assert.equal(typeof recorded.maxAgeSeconds, 'number');
  const maxAge = recorded.maxAgeSeconds;
  for (const document of [recorded, (await readVector('csharp-produced.json')).requestProofs]) {
    const caller = publicKey(document.signingKey);
    for (const item of document.cases) {
      const verdict = await judgeProof(item.method, item.target, fromHex(item.bodyHex), lowered(item.headers), caller,
        document.nowUnixSeconds, new Set(), maxAge);
      assert.equal(verdict, item.verified, item.name);
      checked += 1;
    }
    for (const item of document.replays) {
      const seen = new Set();
      const judge = () => judgeProof(item.method, item.target, fromHex(item.bodyHex), lowered(item.headers), caller,
        document.nowUnixSeconds, seen, maxAge);
      // A replay is recorded with the verdict of its first showing; the second is refused.
      assert.equal(await judge(), item.verified, item.name);
      assert.equal(item.verified, true, item.name);
      assert.equal(await judge(), false, item.name);
      checked += 1;
    }
  }
  assert.ok(checked >= 22);
});

test('request proofs v2: canonicalises every audience the host accepts and refuses every one it refuses', async () => {
  const document = await readVector('request-proof-v2.json');
  for (const item of document.audiences) {
    assert.equal(tryCanonicalOrigin(item.input), item.canonical, item.name);
    assert.equal(canonicalOrigin(item.input), item.canonical, item.name);
    // Canonical is a fixed point.
    assert.equal(tryCanonicalOrigin(item.canonical), item.canonical, item.name);
  }
  for (const item of document.refusedAudiences) {
    assert.equal(tryCanonicalOrigin(item.input), null, item.name);
    assert.throws(() => canonicalOrigin(item.input), item.name);
  }
  assert.ok(document.audiences.length >= 11 && document.refusedAudiences.length >= 22);
  // Schemes named after Object.prototype members are not http or https either.
  for (const input of ['constructor://x.test', 'toString://x.test', '__proto__://x.test', 'hasOwnProperty://x.test:443']) {
    assert.equal(tryCanonicalOrigin(input), null, input);
    assert.throws(() => canonicalOrigin(input), input);
  }
});

test('request proofs v2: composes the signed text of every case and agrees with the host on each verdict', async () => {
  const document = await readVector('request-proof-v2.json');
  const caller = publicKey(document.signingKey);
  let verified = 0;
  for (const item of document.cases) {
    const lines = item.signedText.split('\n');
    const version = lines[0] === 'BAM-REQUEST-PROOF-2' ? 2 : 1;
    const headers = lowered(item.headers);
    const text = await compose(item.method, item.target, Number(headers['x-bam-timestamp']), headers['x-bam-proof-nonce'],
      fromHex(item.bodyHex), version === 2 ? { version, audience: lines[1] } : {});
    assert.equal(text, item.signedText, item.name);
    const verdict = await judgeProof(item.method, item.target, fromHex(item.bodyHex), headers, caller, document.nowUnixSeconds,
      new Set(), document.maxAgeSeconds, { acceptedVersions: document.acceptedVersions, audience: canonicalOrigin(document.hostAudience) });
    assert.equal(verdict, item.verified, item.name);
    if (item.verified) verified += 1;
  }
  assert.ok(document.cases.length >= 8 && verified >= 2);
});

test('request proofs v2: version 1 takes no audience, version 2 needs an origin, and no other version exists', async () => {
  const body = utf8('{}');
  await assert.rejects(compose('GET', '/a', 1790000000, 'fixed-nonce-0001', body, { version: 2 }));
  await assert.rejects(compose('GET', '/a', 1790000000, 'fixed-nonce-0001', body, { version: 2, audience: 'https://x.test/app' }));
  await assert.rejects(compose('GET', '/a', 1790000000, 'fixed-nonce-0001', body, { version: 1, audience: 'https://x.test' }));
  await assert.rejects(compose('GET', '/a', 1790000000, 'fixed-nonce-0001', body, { version: 3 }));
  const text = await compose('GET', '/a', 1790000000, 'fixed-nonce-0001', body, { version: 2, audience: 'HTTPS://X.Test:443/' });
  assert.equal(text.split('\n').slice(0, 2), ['BAM-REQUEST-PROOF-2', 'https://x.test']);
  const keys = await MemoryActorKeyStore.create();
  assert.throws(() => new ProofSigner(keys, { version: 2 }));
  assert.throws(() => new ProofSigner(keys, { version: 2, audience: 'https://user@x.test' }));
  assert.throws(() => new ProofSigner(keys, { version: 2, audience: 'https://x.test?q=1' }));
  assert.throws(() => new ProofSigner(keys, { version: 0 }));
});
