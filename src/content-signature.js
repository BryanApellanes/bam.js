// Content signatures (bam.protocol's spec/content-signature.md): checks that a post, a photo or a video came from an
// account, from its exact bytes and a BAMCSE1 envelope. This mirrors bam.protocol's ContentSignatureVerifier: one
// entry point runs steps 1 to 3 and then hands the certificates to the caller's rules for step 4.
//
// Every part of an envelope comes from anyone, so nothing here reads ASN.1 recursively: certificates are read
// element by element, a fixed number of levels deep, and every length is checked against what holds it.
import { fromUtf8, toHex, utf8 } from './encoding.js';

/** The payload's tag. */
export const CONTENT_TAG = 'BAM-CONTENT-1';
/** The envelope's magic. */
export const ENVELOPE_MAGIC = 'BAMCSE1';
/** The prefix of an inline signature line. */
export const INLINE_PREFIX = 'bam-signature:';
/** The chainRef extension's OID: 1.3.6.1.4.1.64015.1.1, under the Three Headz private enterprise number. */
export const CHAIN_REF_OID = '1.3.6.1.4.1.64015.1.1';
/** The certificate code for a device certificate part that isn't exactly one DER certificate. */
export const MALFORMED_CERTIFICATE = 'MalformedCertificate';

/** The refusal codes, in the order the verifier reaches them. `None` means it verified. */
export const Refusal = Object.freeze({
  None: 'None',
  MalformedEnvelope: 'MalformedEnvelope',
  EnvelopeTooLarge: 'EnvelopeTooLarge',
  MalformedPayload: 'MalformedPayload',
  ContentMismatch: 'ContentMismatch',
  NonCanonicalSignature: 'NonCanonicalSignature',
  BadSignature: 'BadSignature',
  CertificateRefused: 'CertificateRefused',
  AccountMismatch: 'AccountMismatch',
});

export const MAXIMUM_PART_BYTES = 65536;
export const MAXIMUM_RECEIPTS = 8;
export const MAXIMUM_ENVELOPE_BYTES = 262144;
const REQUIRED_PARTS = 4;
const PROCESS_KEY_KIND = 1;
const MAXIMUM_INTEGER = 2n ** 53n - 1n;
const FIELDS = ['account', 'type', 'length', 'sha256', 'signed'];
const TYPE_PUNCTUATION = '!#$&-^_.+';
const MAGIC = utf8(ENVELOPE_MAGIC);
const PREFIX = utf8(INLINE_PREFIX);
// An OID arc longer than this many base-128 bytes (224 bits) is refused: it keeps reading linear in the certificate's size
// (bam.js#34 review). The longest arcs in use, 2.25.<uuid>, take 19.
const MAXIMUM_ARC_BYTES = 32;
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const HALF_ORDER = ORDER >> 1n;
// ecdsa-with-SHA256 with its parameters absent: the only signature algorithm a certificate here may declare.
const ECDSA_WITH_SHA256 = Uint8Array.of(0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02);
// The named-curve P-256 SubjectPublicKeyInfo up to its 65-byte uncompressed point: the one form a key may take.
const SPKI_PREFIX = Uint8Array.of(0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04);

/** Why an envelope, a payload or an inline line wasn't read; `refusal` is one of {@link Refusal}. */
export class ContentSignatureError extends Error {
  constructor(refusal, message) {
    super(message);
    this.name = 'ContentSignatureError';
    this.refusal = refusal;
  }
}

/**
 * Reads a BAMCSE1 envelope: { payload, signature, processCertificate, deviceCertificate, receipts }, each part its own
 * bytes. Throws {@link ContentSignatureError} with EnvelopeTooLarge or MalformedEnvelope.
 */
export function decodeEnvelope(encoded) {
  if (!(encoded instanceof Uint8Array)) throw new TypeError('An envelope is a Uint8Array.');
  if (encoded.length > MAXIMUM_ENVELOPE_BYTES) {
    throw new ContentSignatureError(Refusal.EnvelopeTooLarge, `The envelope is larger than ${MAXIMUM_ENVELOPE_BYTES} bytes.`);
  }
  const malformed = (message) => new ContentSignatureError(Refusal.MalformedEnvelope, message);
  if (encoded.length < MAGIC.length + 1 || !startsWith(encoded, MAGIC, 0)) throw malformed(`The envelope doesn't start with ${ENVELOPE_MAGIC}.`);
  if (encoded[MAGIC.length] !== PROCESS_KEY_KIND) throw malformed(`Kind ${encoded[MAGIC.length]} is not one version 1 defines.`);
  const parts = [];
  let position = MAGIC.length + 1;
  while (position < encoded.length) {
    if (parts.length === REQUIRED_PARTS + MAXIMUM_RECEIPTS) throw malformed(`An envelope has at most ${REQUIRED_PARTS + MAXIMUM_RECEIPTS} parts.`);
    if (encoded.length - position < 4) throw malformed('Bytes after the last part.');
    const declared = ((encoded[position] << 24) >>> 0) + (encoded[position + 1] << 16) + (encoded[position + 2] << 8) + encoded[position + 3];
    position += 4;
    if (declared === 0 || declared > MAXIMUM_PART_BYTES) {
      throw malformed(`Part ${parts.length + 1} declares ${declared} bytes; every part is 1 to ${MAXIMUM_PART_BYTES}.`);
    }
    if (declared > encoded.length - position) throw malformed(`Part ${parts.length + 1} is cut short.`);
    parts.push(encoded.slice(position, position + declared));
    position += declared;
  }
  if (parts.length < REQUIRED_PARTS) {
    throw malformed(`An envelope has the payload, the signature and two certificates; this one has ${parts.length} parts.`);
  }
  const [payload, signature, processCertificate, deviceCertificate, ...receipts] = parts;
  return { payload, signature, processCertificate, deviceCertificate, receipts };
}

/**
 * Reads a BAM-CONTENT-1 payload: { accountId, type, length, sha256, signed }, with length and signed as numbers.
 * Throws {@link ContentSignatureError} with MalformedPayload for anything but the one encoding of valid fields.
 */
export function decodePayload(encoded) {
  if (!(encoded instanceof Uint8Array)) throw new TypeError('A payload is a Uint8Array.');
  const malformed = (message) => new ContentSignatureError(Refusal.MalformedPayload, message);
  let text;
  try {
    text = fromUtf8(encoded);
  } catch {
    throw malformed('The payload is not UTF-8.');
  }
  const lines = text.split('\n');
  if (lines.length !== FIELDS.length + 1 || lines[0] !== CONTENT_TAG) {
    throw malformed(`A payload is the tag ${CONTENT_TAG} and five fields, one per line.`);
  }
  const values = FIELDS.map((field, index) => {
    const line = lines[index + 1];
    if (!line.startsWith(field + ':')) throw malformed(`Line ${index + 2} must be the ${field} field.`);
    return line.slice(field.length + 1);
  });
  const length = decimal(values[2]);
  const signed = decimal(values[4]);
  if (length === null || signed === null) throw malformed('length and signed are decimal integers with no sign and no leading zero.');
  const payload = { accountId: values[0], type: values[1], length, sha256: values[3], signed };
  const problem = payloadProblem(payload);
  if (problem) throw malformed(problem);
  // Every rule above is about characters, so this only catches a reading that isn't the one encoding (a BOM, say).
  if (!same(encodePayload(payload), encoded)) throw malformed('The payload is not the one encoding of its fields.');
  // Within 2^53 - 1, so the numbers a caller reads are exact.
  return { ...payload, length: Number(length), signed: Number(signed) };
}

/** Writes a payload's one encoding. Throws when a field is outside its rule. */
export function encodePayload(payload) {
  const problem = payloadProblem(payload);
  if (problem) throw new Error(problem);
  return utf8([CONTENT_TAG, 'account:' + payload.accountId, 'type:' + payload.type, 'length:' + String(payload.length),
    'sha256:' + payload.sha256, 'signed:' + String(payload.signed)].join('\n'));
}

/** Whether a string is a media type the payload's `type` field allows: lowercase type/subtype, no parameters. */
export function isMediaType(type) {
  if (typeof type !== 'string' || type.length < 3 || type.length > 127) return false;
  const slash = type.indexOf('/');
  if (slash <= 0 || slash !== type.lastIndexOf('/') || slash === type.length - 1) return false;
  if (!isLowerAlphanumeric(type[0]) || !isLowerAlphanumeric(type[slash + 1])) return false;
  for (const c of type) {
    if (c !== '/' && !isLowerAlphanumeric(c) && !TYPE_PUNCTUATION.includes(c)) return false;
  }
  return true;
}

/**
 * Splits a text that may end with an inline signature line. Returns { kind, content, envelope }: kind 'None' when
 * the text's last line isn't a signature line (content is then the whole text), 'Malformed' when it is but its
 * base64url isn't strict, 'Signed' with the content before the line and the envelope's bytes.
 */
export function readInline(text) {
  if (!(text instanceof Uint8Array)) throw new TypeError('A text is a Uint8Array of its bytes.');
  const lastLineFeed = text.lastIndexOf(0x0a);
  const start = lastLineFeed + 1;
  if (lastLineFeed < 0 || !startsWith(text, PREFIX, start)) return { kind: 'None', content: text, envelope: new Uint8Array(0) };
  const content = text.slice(0, lastLineFeed);
  let end = text.length;
  while (end > start + PREFIX.length && (text[end - 1] === 0x20 || text[end - 1] === 0x09 || text[end - 1] === 0x0d)) end--;
  const encoded = text.subarray(start + PREFIX.length, end);
  let ascii = '';
  for (const byte of encoded) {
    if (byte >= 0x80) return { kind: 'Malformed', content, envelope: new Uint8Array(0) };
    ascii += String.fromCharCode(byte);
  }
  const envelope = strictBase64Url(ascii);
  return envelope === null ? { kind: 'Malformed', content, envelope: new Uint8Array(0) } : { kind: 'Signed', content, envelope };
}

/** Whether a DER ECDSA signature is strict DER with both integers in range and a low S (s <= n/2). */
export function isCanonicalSignature(der) {
  if (!(der instanceof Uint8Array) || der.length < 8 || der[0] !== 0x30 || der[1] >= 0x80 || der[1] !== der.length - 2) return false;
  const r = signatureInteger(der, 2);
  if (r === null) return false;
  const s = signatureInteger(der, r.end);
  return s !== null && s.end === der.length && r.value < ORDER && s.value <= HALF_ORDER;
}

/**
 * Stricter inside tbsCertificate than bam.protocol's C# verifier, which leaves that to its platform's loader: a known
 * divergence, which bam.protocol#202 moves into the spec.
 *
 * This checks the certificate's shape for steps 3 and 4; it is not X.509 validation (no signature, issuer, dates or
 * key checks), so the certificate rules must re-check whatever they rely on.
 *
 * Reads exactly one DER X.509 certificate, flat, the way the verifier needs it: the outer structure is DER with
 * minimal lengths and nothing after it, ecdsa-with-SHA256 is declared with no parameters both outside and inside
 * tbsCertificate, and every field of tbsCertificate down to its extensions reads as DER. Returns
 * { spki, extensions: [{ oid, critical, value }] } or null.
 */
export function readCertificate(part) {
  if (!(part instanceof Uint8Array)) return null;
  try {
    const outer = element(part, 0, part.length);
    if (outer.tag !== 0x30 || outer.end !== part.length) return null;
    const tbs = element(part, outer.start, outer.end);
    if (tbs.tag !== 0x30) return null;
    const algorithm = element(part, tbs.end, outer.end);
    if (!same(part.subarray(algorithm.offset, algorithm.end), ECDSA_WITH_SHA256)) return null;
    const signatureValue = element(part, algorithm.end, outer.end);
    if (signatureValue.tag !== 0x03 || signatureValue.end !== outer.end || !isDerBitString(part, signatureValue)) return null;
    return readTbs(part, tbs);
  } catch {
    return null;
  }
}

/** Reads a chainRef extension's value: { accountId, seq, envelopeHash }, or null when it isn't strict DER of one. */
export function decodeChainRef(value) {
  try {
    const outer = element(value, 0, value.length);
    if (outer.tag !== 0x30 || outer.end !== value.length) return null;
    const account = element(value, outer.start, outer.end);
    const seq = element(value, account.end, outer.end);
    const hash = element(value, seq.end, outer.end);
    if (hash.end !== outer.end || account.tag !== 0x04 || seq.tag !== 0x02 || hash.tag !== 0x04) return null;
    if (account.end - account.start !== 32 || hash.end - hash.start !== 32) return null;
    const number = derInteger(value.subarray(seq.start, seq.end));
    if (number === null || number < 0n || number > MAXIMUM_INTEGER) return null;
    return { accountId: toHex(value.subarray(account.start, account.end)), seq: Number(number), envelopeHash: toHex(value.subarray(hash.start, hash.end)) };
  } catch {
    return null;
  }
}

/**
 * A certificate's chainRef: exactly one extension with the chainRef OID, marked critical, whose value decodes.
 * Returns { chainRef } or { error }.
 */
export function chainRefOf(certificate) {
  const found = certificate.extensions.filter((extension) => extension.oid === CHAIN_REF_OID);
  if (found.length === 0) return { error: 'The certificate has no chainRef extension.' };
  if (found.length > 1) return { error: 'The certificate has more than one chainRef extension.' };
  if (!found[0].critical) return { error: 'The chainRef extension is not marked critical.' };
  const chainRef = decodeChainRef(found[0].value);
  return chainRef ? { chainRef } : { error: 'The chainRef is not DER of an account id, a seq and an envelope hash.' };
}

/**
 * Step 4 for a page that can only show steps 1 to 3: refuses every envelope with the code `RulesNotPorted`, so nothing
 * reads as verified. Pass it rather than a rules object that accepts.
 */
export const RULES_NOT_PORTED = Object.freeze({
  check: () => ({ accepted: false, code: 'RulesNotPorted', message: 'The certificate and chain rules are not checked here, so this proves nothing about the account.' }),
});

/**
 * Verifies a detached signature over some content: the content's exact bytes, and the envelope's (a .bamsig file).
 *
 * Steps 1 to 3 do not establish the account. Whoever makes a process certificate writes its chainRef, so they prove only
 * that some key signed the payload and that a certificate claims the payload's account. `verified` and `accountId` mean
 * the account signed only when `rules.check` proves the process certificate chains, through the device certificate, to
 * that account's key chain. A rules object that accepts without that check makes every forged post verify; never
 * accept by default, and use {@link RULES_NOT_PORTED} where the rules aren't available.
 *
 * `rules` is step 4, the certificate and chain rules, as an object with `check(check)` returning (or resolving to)
 * { accepted: true, referenceTime, timeFromReceipt } or { accepted: false, code, message }. `check` carries
 * { envelope, payload, processCertificate, deviceCertificate, processChainRef }, the certificates as their DER bytes.
 *
 * Resolves to { verified, refusal, message, certificateCode, payload, accountId, type, referenceTime, timeFromReceipt }.
 * A refusal names the first step that failed. The payload is there once it decoded, but nothing vouches for it unless
 * verified; accountId, type and referenceTime (Unix seconds) are only set when verified.
 */
export async function verifyContent(content, envelope, rules) {
  if (!(content instanceof Uint8Array) || !(envelope instanceof Uint8Array)) throw new TypeError('The content and the envelope are Uint8Arrays.');
  if (!rules || typeof rules.check !== 'function') throw new TypeError('The rules are an object with a check method.');
  // 1. The envelope and payload decode.
  let decoded;
  let payload;
  try {
    decoded = decodeEnvelope(envelope);
    payload = decodePayload(decoded.payload);
  } catch (error) {
    if (error instanceof ContentSignatureError) return refused(error.refusal, error.message);
    throw error;
  }
  // 2. The content matches.
  if (content.length !== payload.length || toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', content))) !== payload.sha256) {
    return refused(Refusal.ContentMismatch, 'These bytes are not the content that was signed.', payload);
  }
  // 3. The signature verifies under the process certificate's key.
  if (!isCanonicalSignature(decoded.signature)) return refused(Refusal.NonCanonicalSignature, 'The signature is not strict DER with a low S.', payload);
  const process = readCertificate(decoded.processCertificate);
  const key = process ? await processKey(process.spki) : null;
  if (!key) return refused(Refusal.BadSignature, 'The process certificate is not exactly one DER X.509 certificate with a P-256 key.', payload);
  const verified = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, rawSignature(decoded.signature), decoded.payload);
  if (!verified) return refused(Refusal.BadSignature, "The signature doesn't verify over the payload under the process certificate's key.", payload);
  // The account the payload names is the one the process certificate's chainRef names.
  const reference = chainRefOf(process);
  if (reference.error) return refused(Refusal.AccountMismatch, `The process certificate names no account: ${reference.error}`, payload);
  if (reference.chainRef.accountId !== payload.accountId) {
    return refused(Refusal.AccountMismatch, "The process certificate's chainRef names another account than the payload.", payload);
  }
  // 4. The certificates and the chain.
  if (!readCertificate(decoded.deviceCertificate)) {
    return refused(Refusal.CertificateRefused, 'The device certificate is not exactly one DER X.509 certificate.', payload, MALFORMED_CERTIFICATE);
  }
  const verdict = await rules.check({
    envelope: decoded, payload, processCertificate: decoded.processCertificate, deviceCertificate: decoded.deviceCertificate, processChainRef: reference.chainRef,
  });
  if (!verdict || verdict.accepted !== true) {
    const code = typeof verdict?.code === 'string' && verdict.code.trim() ? verdict.code : 'Refused';
    return refused(Refusal.CertificateRefused, verdict?.message ?? 'The certificates or the chain were refused.', payload, code);
  }
  if (!Number.isSafeInteger(verdict.referenceTime) || verdict.referenceTime < 0) {
    return refused(Refusal.CertificateRefused, 'The rules accepted without a reference time in Unix seconds.', payload, 'NoReferenceTime');
  }
  return {
    verified: true, refusal: Refusal.None, message: null, certificateCode: null, payload, accountId: payload.accountId, type: payload.type,
    referenceTime: verdict.referenceTime, timeFromReceipt: verdict.timeFromReceipt === true,
  };
}

/**
 * Verifies a text that may end with an inline signature line, as {@link verifyContent} does. Resolves to null when the
 * text has no inline signature, and to a MalformedEnvelope refusal when its signature line isn't strict base64url.
 */
export async function verifyInline(text, rules) {
  const read = readInline(text);
  if (read.kind === 'None') return null;
  if (read.kind === 'Malformed') return refused(Refusal.MalformedEnvelope, 'The signature line is not strict base64url.');
  return verifyContent(read.content, read.envelope, rules);
}

function refused(refusal, message, payload = null, certificateCode = null) {
  return { verified: false, refusal, message, certificateCode, payload, accountId: null, type: null, referenceTime: null, timeFromReceipt: false };
}

// The process certificate's key, only when it is the canonical 91-byte P-256 SubjectPublicKeyInfo on the curve.
async function processKey(spki) {
  if (spki.length !== SPKI_PREFIX.length + 64 || !startsWith(spki, SPKI_PREFIX, 0)) return null;
  try {
    return await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  } catch {
    return null;
  }
}

// A canonical DER signature as the 64-byte r||s WebCrypto verifies.
function rawSignature(der) {
  const r = signatureInteger(der, 2);
  const s = signatureInteger(der, r.end);
  const raw = new Uint8Array(64);
  raw.set(fromBigInt(r.value), 0);
  raw.set(fromBigInt(s.value), 32);
  return raw;
}

function fromBigInt(value) {
  const hex = value.toString(16).padStart(64, '0');
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

// An ECDSA-Sig-Value integer: positive, minimal, 1 to 33 bytes, not zero.
function signatureInteger(der, position) {
  if (position + 2 > der.length || der[position] !== 0x02) return null;
  const length = der[position + 1];
  const start = position + 2;
  if (length === 0 || length > 33 || start + length > der.length) return null;
  if ((der[start] & 0x80) !== 0 || (der[start] === 0 && (length === 1 || (der[start + 1] & 0x80) === 0))) return null;
  const value = BigInt('0x' + toHex(der.subarray(start, start + length)));
  return value === 0n ? null : { value, end: start + length };
}

// tbsCertificate, read field by field: [0] version, serialNumber, signature, issuer, validity, subject,
// subjectPublicKeyInfo, [1] and [2] unique ids, [3] extensions, and nothing after.
function readTbs(part, tbs) {
  let next = element(part, tbs.start, tbs.end);
  if (next.tag === 0xa0) {
    const version = element(part, next.start, next.end);
    if (version.tag !== 0x02 || version.end !== next.end) return null;
    const number = derInteger(part.subarray(version.start, version.end));
    // version is DEFAULT v1, so DER leaves an explicit v1 (0) out: only 1 (v2) and 2 (v3) may be written.
    if (number !== 1n && number !== 2n) return null;
    next = element(part, next.end, tbs.end);
  }
  if (next.tag !== 0x02 || derInteger(part.subarray(next.start, next.end)) === null) return null;
  const algorithm = element(part, next.end, tbs.end);
  if (!same(part.subarray(algorithm.offset, algorithm.end), ECDSA_WITH_SHA256)) return null;
  const issuer = element(part, algorithm.end, tbs.end);
  if (!isName(part, issuer)) return null;
  const validity = element(part, issuer.end, tbs.end);
  if (!isValidity(part, validity)) return null;
  const subject = element(part, validity.end, tbs.end);
  if (!isName(part, subject)) return null;
  const spkiElement = element(part, subject.end, tbs.end);
  if (!isSubjectPublicKeyInfo(part, spkiElement)) return null;
  const spki = part.slice(spkiElement.offset, spkiElement.end);
  let position = spkiElement.end;
  let extensions = [];
  let last = 0;
  while (position < tbs.end) {
    const field = element(part, position, tbs.end);
    // The unique ids are IMPLICIT BIT STRINGs, so primitive in DER; extensions are an explicit [3].
    const order = { 0x81: 1, 0x82: 2, 0xa3: 3 }[field.tag];
    if (!order || order <= last) return null;
    last = order;
    if (order !== 3 && !isDerBitString(part, field)) return null;
    if (order === 3) {
      extensions = readExtensions(part, field);
      if (!extensions) return null;
    }
    position = field.end;
  }
  return { spki, extensions };
}

function readExtensions(part, explicit) {
  const list = element(part, explicit.start, explicit.end);
  if (list.tag !== 0x30 || list.end !== explicit.end || list.start === list.end) return null;
  const extensions = [];
  let position = list.start;
  while (position < list.end) {
    const extension = element(part, position, list.end);
    if (extension.tag !== 0x30) return null;
    const oid = element(part, extension.start, extension.end);
    if (oid.tag !== 0x06) return null;
    let field = element(part, oid.end, extension.end);
    let critical = false;
    if (field.tag === 0x01) {
      // DER leaves out a FALSE critical (its default), so a BOOLEAN here is one byte of 0xff.
      if (field.end - field.start !== 1 || part[field.start] !== 0xff) return null;
      critical = true;
      field = element(part, field.end, extension.end);
    }
    if (field.tag !== 0x04 || field.end !== extension.end) return null;
    const name = oidText(part.subarray(oid.start, oid.end));
    if (name === null) return null;
    extensions.push({ oid: name, critical, value: part.slice(field.start, field.end) });
    position = extension.end;
  }
  return extensions;
}

// A Name: a SEQUENCE of SETs, each of SEQUENCEs holding an OID and one primitive value. Read three levels, flat.
function isName(part, name) {
  if (name.tag !== 0x30) return false;
  for (let position = name.start; position < name.end;) {
    const set = element(part, position, name.end);
    if (set.tag !== 0x31 || set.start === set.end) return false;
    for (let inner = set.start; inner < set.end;) {
      const pair = element(part, inner, set.end);
      if (pair.tag !== 0x30) return false;
      const type = element(part, pair.start, pair.end);
      const value = element(part, type.end, pair.end);
      if (type.tag !== 0x06 || value.end !== pair.end || (value.tag & 0x20) !== 0 || oidText(part.subarray(type.start, type.end)) === null) return false;
      inner = pair.end;
    }
    position = set.end;
  }
  return true;
}

// Validity: a SEQUENCE of two times, each a UTCTime or a GeneralizedTime.
function isValidity(part, validity) {
  if (validity.tag !== 0x30) return false;
  const notBefore = element(part, validity.start, validity.end);
  const notAfter = element(part, notBefore.end, validity.end);
  return notAfter.end === validity.end && isTime(part, notBefore) && isTime(part, notAfter);
}

// A Time as RFC 5280 has it in DER: UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ, a real date and time.
function isTime(part, time) {
  const length = time.end - time.start;
  if (!((time.tag === 0x17 && length === 13) || (time.tag === 0x18 && length === 15)) || part[time.end - 1] !== 0x5a) return false;
  let text = '';
  for (let i = time.start; i < time.end - 1; i++) {
    if (part[i] < 0x30 || part[i] > 0x39) return false;
    text += String.fromCharCode(part[i]);
  }
  const at = text.length - 10;
  const [month, day, hour, minute, second] = [0, 2, 4, 6, 8].map((offset) => Number(text.slice(at + offset, at + offset + 2)));
  const year = time.tag === 0x17 ? Number(text.slice(0, 2)) : Number(text.slice(0, 4));
  const days = new Date(Date.UTC(time.tag === 0x17 ? 2000 + year : year, month, 0)).getUTCDate();
  return month >= 1 && month <= 12 && day >= 1 && day <= days && hour <= 23 && minute <= 59 && second <= 59;
}

// SubjectPublicKeyInfo's shape: SEQUENCE { AlgorithmIdentifier SEQUENCE { OID, optional parameters }, BIT STRING }.
function isSubjectPublicKeyInfo(part, spki) {
  if (spki.tag !== 0x30) return false;
  const algorithm = element(part, spki.start, spki.end);
  const key = element(part, algorithm.end, spki.end);
  if (algorithm.tag !== 0x30 || key.tag !== 0x03 || key.end !== spki.end || !isDerBitString(part, key)) return false;
  const oid = element(part, algorithm.start, algorithm.end);
  if (oid.tag !== 0x06 || oidText(part.subarray(oid.start, oid.end)) === null) return false;
  return oid.end === algorithm.end || element(part, oid.end, algorithm.end).end === algorithm.end;
}

// A BIT STRING as DER has it: an unused-bit count of 0 to 7, none for an empty string, and those bits zero.
function isDerBitString(part, bitString) {
  if (bitString.start === bitString.end) return false;
  const unused = part[bitString.start];
  if (unused > 7 || (unused > 0 && bitString.end - bitString.start === 1)) return false;
  return unused === 0 || (part[bitString.end - 1] & ((1 << unused) - 1)) === 0;
}

// One DER element's header inside [offset, limit): a one-byte tag (low tag number) and a minimal definite length.
function element(bytes, offset, limit) {
  if (offset + 2 > limit) throw new Error('Not DER.');
  const tag = bytes[offset];
  if ((tag & 0x1f) === 0x1f) throw new Error('Not DER.');
  let length = bytes[offset + 1];
  let start = offset + 2;
  if (length === 0x80) throw new Error('Not DER.');
  if (length > 0x80) {
    const count = length & 0x7f;
    if (count > 3 || start + count > limit || bytes[start] === 0) throw new Error('Not DER.');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[start + i];
    if (length < 0x80) throw new Error('Not DER.');
    start += count;
  }
  if (length > limit - start) throw new Error('Not DER.');
  return { tag, offset, start, end: start + length };
}

// A DER INTEGER's contents as a BigInt (two's complement), or null when not minimal.
function derInteger(contents) {
  if (contents.length === 0) return null;
  if (contents.length > 1 && ((contents[0] === 0x00 && (contents[1] & 0x80) === 0) || (contents[0] === 0xff && (contents[1] & 0x80) !== 0))) return null;
  let value = BigInt('0x' + toHex(contents));
  if (contents[0] & 0x80) value -= 1n << BigInt(contents.length * 8);
  return value;
}

// An OID's dotted text from its contents, or null when the arcs aren't minimal base-128.
function oidText(contents) {
  if (contents.length === 0 || contents[contents.length - 1] & 0x80) return null;
  const arcs = [];
  let value = 0n;
  let first = true;
  let arcBytes = 0;
  for (let i = 0; i < contents.length; i++) {
    if (value === 0n && contents[i] === 0x80) return null;
    if (++arcBytes > MAXIMUM_ARC_BYTES) return null;
    value = (value << 7n) | BigInt(contents[i] & 0x7f);
    if ((contents[i] & 0x80) === 0) {
      if (first) {
        const top = value < 40n ? 0n : value < 80n ? 1n : 2n;
        arcs.push(top, value - top * 40n);
        first = false;
      } else {
        arcs.push(value);
      }
      value = 0n;
      arcBytes = 0;
    }
  }
  return arcs.join('.');
}

function strictBase64Url(text) {
  if (text.length === 0 || text.length % 4 === 1) return null;
  let bits = 0;
  let count = 0;
  // Sized up front: a long line costs its bytes once, not a number per byte (bam.js#34 review).
  const out = new Uint8Array(Math.floor((text.length * 6) / 8));
  let written = 0;
  for (const c of text) {
    const index = BASE64URL_ALPHABET.indexOf(c);
    if (index < 0) return null;
    bits = (bits << 6) | index;
    count += 6;
    if (count >= 8) {
      count -= 8;
      out[written++] = (bits >> count) & 0xff;
    }
  }
  // The final character's unused bits must be zero, so the text is the one encoding of its bytes.
  if ((bits & ((1 << count) - 1)) !== 0) return null;
  return out;
}

function decimal(text) {
  if (text.length === 0 || text.length > 19 || (text.length > 1 && text[0] === '0') || !/^[0-9]+$/.test(text)) return null;
  const value = BigInt(text);
  return value > 9223372036854775807n ? null : value;
}

function payloadProblem(payload) {
  if (typeof payload.accountId !== 'string' || !isHex64(payload.accountId)) return 'account is 64 lowercase hex digits.';
  if (!isMediaType(payload.type)) return 'type is a lowercase media type with no parameters (spec/content-signature.md, "Payload").';
  if (!isWholeNumber(payload.length)) return 'length is 0 to 2^53 - 1.';
  if (typeof payload.sha256 !== 'string' || !isHex64(payload.sha256)) return 'sha256 is 64 lowercase hex digits.';
  if (!isWholeNumber(payload.signed)) return 'signed is 0 to 2^53 - 1 Unix seconds.';
  return null;
}

// 0 to 2^53 - 1, as a number or a bigint.
function isWholeNumber(value) {
  if (typeof value === 'bigint') return value >= 0n && value <= MAXIMUM_INTEGER;
  return Number.isSafeInteger(value) && value >= 0;
}

function isHex64(text) {
  return /^[0-9a-f]{64}$/.test(text);
}

function isLowerAlphanumeric(c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

function startsWith(bytes, prefix, offset) {
  if (bytes.length - offset < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (bytes[offset + i] !== prefix[i]) return false;
  return true;
}

function same(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

