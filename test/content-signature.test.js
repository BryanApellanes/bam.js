// Holds the content-signature verifier (bam.js#33) to bam.protocol's content-signature vectors, the same file the C#
// ContentSignatureVerifier and bam.py are held to. Step 4 (the SKIP certificate and chain rules) is a stand-in here
// that accepts at the signer's time and records what it was given; the rules themselves are a later port.
import {
  CHAIN_REF_OID, ContentSignatureError, MAXIMUM_ENVELOPE_BYTES, Refusal, b64Decode, decodeChainRef, decodeEnvelope, decodePayload,
  encodePayload, isCanonicalSignature, isMediaType, readCertificate, readInline, utf8, verifyContent, verifyInline,
} from '../src/index.js';
import { assert, readVector, test } from './support/harness.js';

const vectors = await readVector('content-signature.json');
const chain = await readVector('account-key-chain.json');
const signer = vectors.signer;

/** Step 4's stand-in: accepts at the signer's own time and keeps each check it was asked. */
function standInRules(verdict = null) {
  const checks = [];
  return {
    checks,
    check(check) {
      checks.push(check);
      return verdict ?? { accepted: true, referenceTime: check.payload.signed, timeFromReceipt: false };
    },
  };
}

test('content signature: every valid vector verifies at the signer\'s time', async () => {
  for (const vector of vectors.valid) {
    const rules = standInRules();
    const result = await verifyContent(b64Decode(vector.contentBase64), b64Decode(vector.envelopeBase64), rules);
    const expect = vector.expect;
    assert.equal([result.verified, result.refusal, result.accountId, result.type, result.referenceTime, result.timeFromReceipt],
      [true, Refusal.None, expect.accountId, expect.type, expect.referenceTime, false], vector.name);
    assert.equal([result.payload.length, result.payload.sha256, result.payload.signed], [expect.length, expect.sha256, expect.signed], vector.name);
    assert.equal(rules.checks.length, 1, `${vector.name}: the rules are asked once`);
  }
  assert.equal(vectors.valid.length, 4);
});

test('content signature: the rules get the signer\'s certificates, the payload and the process chainRef', async () => {
  const vector = vectors.valid[0];
  const rules = standInRules();
  await verifyContent(b64Decode(vector.contentBase64), b64Decode(vector.envelopeBase64), rules);
  const [check] = rules.checks;
  assert.equal(check.processCertificate, b64Decode(signer.processCertificateBase64));
  assert.equal(check.deviceCertificate, b64Decode(signer.deviceCertificateBase64));
  assert.equal(check.processChainRef, { accountId: signer.accountId, seq: signer.chainSeq, envelopeHash: signer.chainEnvelopeHash });
  assert.equal(check.payload.accountId, signer.accountId);
  assert.equal(check.envelope.receipts.length, 0);
});

test('content signature: every refused vector is refused at its step, with its code', async () => {
  for (const vector of vectors.refused) {
    const rules = standInRules();
    const result = await verifyContent(b64Decode(vector.contentBase64), b64Decode(vector.envelopeBase64), rules);
    assert.equal([result.verified, result.refusal, result.certificateCode], [false, vector.refusal, vector.certificateCode ?? null], vector.name);
    assert.equal([result.accountId, result.type, result.referenceTime], [null, null, null], `${vector.name}: nothing vouched for`);
    assert.equal(rules.checks.length, 0, `${vector.name}: refused before the rules`);
  }
  assert.equal(vectors.refused.length, 30);
});

test('content signature: a refusal from the rules comes back as CertificateRefused with their code', async () => {
  const vector = vectors.valid[0];
  const refusing = standInRules({ accepted: false, code: 'KeyRemoved', message: 'The device key was removed.' });
  const result = await verifyContent(b64Decode(vector.contentBase64), b64Decode(vector.envelopeBase64), refusing);
  assert.equal([result.verified, result.refusal, result.certificateCode, result.message, result.accountId],
    [false, Refusal.CertificateRefused, 'KeyRemoved', 'The device key was removed.', null]);
  for (const verdict of [undefined, { accepted: 'yes' }, { accepted: false, code: '  ' }]) {
    const odd = await verifyContent(b64Decode(vector.contentBase64), b64Decode(vector.envelopeBase64), { check: () => verdict });
    assert.equal([odd.verified, odd.refusal], [false, Refusal.CertificateRefused], `verdict ${JSON.stringify(verdict)} is a refusal`);
  }
});

test('content signature: every malformed envelope is refused, and a long one before it is read', async () => {
  const content = b64Decode(vectors.valid[0].contentBase64);
  for (const vector of vectors.malformedEnvelopes) {
    const result = await verifyContent(content, b64Decode(vector.envelopeBase64), standInRules());
    assert.equal(result.refusal, vector.refusal, vector.name);
  }
  const tooLong = new Uint8Array(MAXIMUM_ENVELOPE_BYTES + 1);
  assert.equal((await verifyContent(content, tooLong, standInRules())).refusal, Refusal.EnvelopeTooLarge);
  const error = assert.throws(() => decodeEnvelope(tooLong));
  assert.ok(error instanceof ContentSignatureError && error.refusal === Refusal.EnvelopeTooLarge);
});

test('content signature: eight receipts decode, and the content and signature still verify', async () => {
  const decoded = decodeEnvelope(b64Decode(vectors.eightReceipts.envelopeBase64));
  assert.equal(decoded.receipts.length, vectors.eightReceipts.receiptCount);
  const rules = standInRules();
  const result = await verifyContent(b64Decode(vectors.valid[0].contentBase64), b64Decode(vectors.eightReceipts.envelopeBase64), rules);
  assert.equal(result.refusal, Refusal.None);
  assert.equal(rules.checks[0].envelope.receipts.length, 8);
});

test('content signature: every malformed payload is refused, and the valid ones are their one encoding', async () => {
  for (const vector of vectors.malformedPayloads) {
    const error = assert.throws(() => decodePayload(b64Decode(vector.payloadBase64)), vector.name);
    assert.ok(error instanceof ContentSignatureError && error.refusal === Refusal.MalformedPayload, `${vector.name}: ${error}`);
  }
  for (const vector of vectors.valid) {
    const payload = decodePayload(utf8(vector.payloadText));
    assert.equal(encodePayload(payload), utf8(vector.payloadText), vector.name);
  }
  assert.equal(vectors.malformedPayloads.length, 24);
});

test('content signature: inline texts split, stay whole, or are refused as the vectors say', async () => {
  let signed = 0;
  for (const vector of vectors.inline) {
    const text = utf8(vector.postText);
    const read = readInline(text);
    const result = await verifyInline(text, standInRules());
    if (vector.result === 'Signed') {
      signed += 1;
      assert.equal([read.kind, read.content, read.envelope], ['Signed', b64Decode(vector.contentBase64), b64Decode(vector.envelopeBase64)], vector.name);
      assert.equal(result.refusal, Refusal.None, vector.name);
    } else if (vector.result === 'None') {
      assert.equal([read.kind, result], ['None', null], vector.name);
    } else {
      // A line that isn't strict base64url is refused as it is read; one that decodes to something other than an
      // envelope is read as Signed and refused when the envelope doesn't decode. Either way it is MalformedEnvelope.
      assert.ok(read.kind === 'Malformed' || read.kind === 'Signed', vector.name);
      assert.equal([result.verified, result.refusal], [false, vector.result], vector.name);
    }
  }
  assert.equal([vectors.inline.length, signed], [15, 4]);
});

test('content signature: the signer\'s certificates and each refused process certificate read as one DER certificate', () => {
  for (const name of ['processCertificateBase64', 'deviceCertificateBase64']) {
    const certificate = readCertificate(b64Decode(signer[name]));
    assert.ok(certificate, name);
    const chainRef = certificate.extensions.find((extension) => extension.oid === CHAIN_REF_OID);
    assert.ok(chainRef?.critical, `${name} carries a critical chainRef`);
    assert.equal(decodeChainRef(chainRef.value), { accountId: signer.accountId, seq: signer.chainSeq, envelopeHash: signer.chainEnvelopeHash }, name);
  }
  // These the C# verifier loads and hands to the rules, which refuse them; step 3 must read them too.
  for (const vector of vectors.processCertificatesRefused.certificates) {
    assert.ok(readCertificate(b64Decode(vector.certificateBase64)), vector.name);
  }
  assert.equal(chain.accountId, signer.accountId);
});

test('content signature: chainRef values must be strict DER of 32 bytes, a seq to 2^53 - 1 and 32 bytes', () => {
  const ref = (accountLength, seqHex, hashLength, extra = '') => {
    const account = '04' + accountLength.toString(16).padStart(2, '0') + '11'.repeat(accountLength);
    const seq = '02' + (seqHex.length / 2).toString(16).padStart(2, '0') + seqHex;
    const hash = '04' + hashLength.toString(16).padStart(2, '0') + '22'.repeat(hashLength);
    const body = account + seq + hash + extra;
    return Uint8Array.from((('30' + (body.length / 2).toString(16).padStart(2, '0')) + body).match(/../g).map((byte) => parseInt(byte, 16)));
  };
  assert.equal(decodeChainRef(ref(32, '01', 32)), { accountId: '11'.repeat(32), seq: 1, envelopeHash: '22'.repeat(32) });
  assert.equal(decodeChainRef(ref(32, '1fffffffffffff', 32)).seq, 2 ** 53 - 1);
  for (const [name, bytes] of [
    ['a seq past 2^53 - 1', ref(32, '20000000000000', 32)],
    ['a negative seq', ref(32, 'ff', 32)],
    ['a seq with a needless leading zero', ref(32, '0001', 32)],
    ['a 31-byte account', ref(31, '01', 32)],
    ['a 33-byte hash', ref(32, '01', 33)],
    ['a fourth field', ref(32, '01', 32, '0500')],
  ]) {
    assert.equal(decodeChainRef(bytes), null, name);
  }
});

test('content signature: signatures must be strict DER with a low S', () => {
  const order = 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551';
  const half = '7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8';
  const sig = (r, s) => Uint8Array.from((`30${((r.length + s.length) / 2 + 4).toString(16).padStart(2, '0')}02${(r.length / 2).toString(16).padStart(2, '0')}${r}02${(s.length / 2).toString(16).padStart(2, '0')}${s}`).match(/../g).map((byte) => parseInt(byte, 16)));
  assert.ok(isCanonicalSignature(sig('01', half)), 's = n/2 is low');
  assert.ok(!isCanonicalSignature(sig('01', '00' + 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550')), 's = n - 1 is high');
  assert.ok(!isCanonicalSignature(sig('00' + order, '01')), 'r = n is out of range');
  assert.ok(!isCanonicalSignature(sig('00', '01')), 'r = 0');
  assert.ok(!isCanonicalSignature(sig('0001', '01')), 'a needless leading zero');
  assert.ok(!isCanonicalSignature(sig('81', '01')), 'a negative r');
});

test('content signature: media types follow the payload\'s rule', () => {
  for (const type of ['text/plain', 'image/png', 'application/vnd.bam+json', 'a/b', 'x/1!#$&-^_.+']) assert.ok(isMediaType(type), type);
  for (const type of ['text', 'Text/plain', 'text/plain; charset=utf-8', '/plain', 'text/', 'a/b/c', '-a/b', 'a/.b', 'ab', 'a/' + 'b'.repeat(126)]) {
    assert.ok(!isMediaType(type), type);
  }
});

test('content signature: a certificate is refused for a long-form length that fits the short form', () => {
  const certificate = b64Decode(signer.processCertificateBase64);
  assert.equal([certificate[0], certificate[1], certificate[4], certificate[5]], [0x30, 0x82, 0x30, 0x82]);
  // Walk tbsCertificate's first fields (version, serial, signature, issuer) to validity, a short-form SEQUENCE.
  let position = 8;
  for (let field = 0; field < 4; field++) position += 2 + certificate[position + 1];
  assert.equal([certificate[position], certificate[position + 1] < 0x80], [0x30, true]);
  // The same certificate with validity's length written 81 nn, and the outer and tbsCertificate lengths one longer.
  const longForm = new Uint8Array(certificate.length + 1);
  longForm.set(certificate.subarray(0, position + 1), 0);
  longForm[position + 1] = 0x81;
  longForm.set(certificate.subarray(position + 1), position + 2);
  for (const at of [2, 6]) {
    const length = ((certificate[at] << 8) | certificate[at + 1]) + 1;
    longForm[at] = length >> 8;
    longForm[at + 1] = length & 0xff;
  }
  assert.ok(readCertificate(certificate), 'the certificate as signed reads');
  assert.equal(readCertificate(longForm), null);
});
