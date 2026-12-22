// The account key chain (bam.protocol's spec/account-key-chain.md): the signed, hash-linked log that says which device
// keys and recovery passkeys speak for an account. This mirrors bam.protocol's C# Bam.Protocol.Accounts: the envelope
// and entry codecs, AccountKeyChainVerifier and the AccountKeyState it folds a chain to.
//
// This is part B of bam.protocol#103 (entries signed by device keys) and part C's first slice (bam.protocol#251): a
// recovery passkey's WebAuthn assertion, checked against the verifier's relying-party policy, may sign remove-device,
// mark-compromised and settle. The delayed entries (a passkey's add-device, and reset-devices) are refused as
// NotYetSupported until part C's delay rules land (bam.protocol#253), as the C# verifier refuses them.
import { coseKeyProblem } from './cose-key.js';
import { isCanonicalSignature } from './content-signature.js';
import { b64urlEncode, strictB64urlDecode, toHex, utf8 } from './encoding.js';
import { canonicalSpki, verify } from './keys.js';
import {
  RelyingPartyPolicy, TYPE_GET, challengeFor, readAssertionAuthenticatorData, readClientData, recoveryPublicKey, rpTag,
} from './webauthn.js';

/** An entry's tag: the first line of its payload. */
export const ACCOUNT_KEY_TAG = 'BAM-ACCOUNT-KEY-1';
/** An envelope's magic. */
export const ACCOUNT_KEY_MAGIC = 'BAMAKE1';
/** The most bytes one envelope part may have. */
export const ACCOUNT_KEY_MAXIMUM_PART_BYTES = 65536;
/** The most bytes an encoded envelope may have. */
export const ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES = 262144;
/** The most entries a chain may have, unless a host lowers it. */
export const ACCOUNT_KEY_MAXIMUM_ENTRIES = 1024;
/** The most code points a device's name may have. */
export const MAXIMUM_NAME_LENGTH = 64;
/** The levels a chain can belong to. Genesis names one, and nothing changes it. */
export const LEVELS = Object.freeze(['dev', 'test', 'prod']);

/** How an entry's signature is carried. */
export const SignatureKind = Object.freeze({ Der: 1, WebAuthn: 2 });

/** Why a chain was refused (spec/account-key-chain.md, "Refusal codes"). */
export const AccountKeyRefusal = Object.freeze(Object.fromEntries([
  'EmptyChain', 'TooManyEntries', 'EnvelopeTooLarge', 'MalformedEnvelope', 'MalformedEntry',
  'SeqOutOfOrder', 'WrongAccount', 'BadPrev',
  'SignerNotCurrent', 'RequestKeyCannotSign', 'WrongSignatureKind', 'NonCanonicalSignature', 'BadSignature',
  'WrongLevel',
  'SoftwareKeyCannotAddDevice', 'SoftwareKeyCannotRemoveHardware', 'KeyAlreadyListed', 'UnknownKey', 'WouldLoosenRemoval',
  'RecoveryAlreadyListed', 'UnknownRecovery', 'DomainAlreadyLinked', 'DomainNotLinked',
  'NotYetSupported',
  'SoftwareKeyCannotChangeRecovery', 'UnsupportedRecoveryKey', 'RpIdNotAllowed', 'OriginNotAllowed', 'BadAssertion', 'RpTagMismatch',
  'PasskeyCannotSign', 'PasskeyCannotRemoveLastDevice', 'BadSettle',
].map((code) => [code, code])));

/** How {@link AccountKeyState#resolveChainRef} found a chainRef, checked in this order. */
export const ChainRefResolution = Object.freeze({
  Resolved: 'Resolved',
  WrongAccount: 'WrongAccount',
  NoSuchEntry: 'NoSuchEntry',
  HashMismatch: 'HashMismatch',
  KeyNotListedThere: 'KeyNotListedThere',
});

const OPS = ['genesis', 'add-device', 'remove-device', 'add-recovery', 'remove-recovery', 'link', 'unlink', 'mark-compromised', 'reset-devices', 'settle'];
const PROTECTIONS = ['software', 'hardware', 'strongbox'];
const REASONS = ['retired', 'compromised'];
const MAXIMUM_CREDENTIAL_BYTES = 1023;
const MAXIMUM_COSE_KEY_BYTES = 1024;
const SALT_BYTES = 16;
const LONG_MAX = 2n ** 63n - 1n;
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const MAGIC = utf8(ACCOUNT_KEY_MAGIC);
const BASE64URL = /^[A-Za-z0-9_-]*$/;
// Unicode White_Space: a name may not start or end with one.
const WHITE_SPACE = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
  0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000]);
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
// Cc (U+0000 to U+001F, U+007F to U+009F), Zl (U+2028) and Zp (U+2029).
const FORBIDDEN_CHARACTER = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

/** Why a payload or an envelope didn't encode or decode. */
export class AccountKeyCodecError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AccountKeyCodecError';
  }
}

/**
 * A whole number as the chain's codecs give it: a number when it is at most 2^53 - 1, so it is exact, and a bigint
 * above that. The same value always comes back as the same type, so === compares them.
 */
export function wholeNumber(value) {
  const big = BigInt(value);
  return big <= BigInt(Number.MAX_SAFE_INTEGER) && big >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(big) : big;
}

/** Lowercase hex SHA-256 of an encoded envelope: what the next entry carries as prev. */
export async function envelopeHash(encoded) {
  return sha256Hex(encoded);
}

// ---------------------------------------------------------------------------------------------------------------
// Envelope

/**
 * Writes an envelope: { kind, payload, signature } for DER, and for WebAuthn also authenticatorData, clientDataJson,
 * rpId and salt. Throws {@link AccountKeyCodecError} for an empty part, a part or the whole over its limit, an RP id
 * that isn't one, or a salt that isn't 16 bytes.
 */
export function encodeAccountKeyEnvelope(envelope) {
  const parts = [envelope.payload];
  if (envelope.kind === SignatureKind.WebAuthn) {
    if (!isRpId(envelope.rpId)) throw new AccountKeyCodecError('The RP id must be a lowercase DNS name.');
    if (!(envelope.salt instanceof Uint8Array) || envelope.salt.length !== SALT_BYTES) throw new AccountKeyCodecError(`The salt must be ${SALT_BYTES} bytes.`);
    parts.push(envelope.authenticatorData, envelope.clientDataJson, envelope.signature, utf8(envelope.rpId), envelope.salt);
  } else if (envelope.kind === SignatureKind.Der) {
    parts.push(envelope.signature);
  } else {
    throw new AccountKeyCodecError(`${envelope.kind} is not a signature kind.`);
  }
  if (parts.some((part) => !(part instanceof Uint8Array) || part.length === 0 || part.length > ACCOUNT_KEY_MAXIMUM_PART_BYTES)) {
    throw new AccountKeyCodecError(`Every part must be 1 to ${ACCOUNT_KEY_MAXIMUM_PART_BYTES} bytes.`);
  }
  const length = MAGIC.length + 1 + parts.reduce((sum, part) => sum + 4 + part.length, 0);
  if (length > ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES) {
    throw new AccountKeyCodecError(`The envelope would be ${length} bytes; at most ${ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES} are allowed.`);
  }
  const encoded = new Uint8Array(length);
  encoded.set(MAGIC, 0);
  encoded[MAGIC.length] = envelope.kind;
  let offset = MAGIC.length + 1;
  for (const part of parts) {
    new DataView(encoded.buffer).setUint32(offset, part.length);
    encoded.set(part, offset + 4);
    offset += 4 + part.length;
  }
  return encoded;
}

/**
 * Reads an envelope. Returns { kind, payload, signature } for DER, and for WebAuthn also authenticatorData,
 * clientDataJson, rpId and salt. Throws {@link AccountKeyCodecError} for the wrong magic, an unknown kind, a part that
 * is empty, over its limit or cut short, the wrong number of parts, bytes after the last part, or a bad RP id or salt.
 */
export function decodeAccountKeyEnvelope(encoded) {
  if (!(encoded instanceof Uint8Array)) throw new TypeError('An envelope is a Uint8Array.');
  if (encoded.length > ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES) {
    throw new AccountKeyCodecError(`The envelope is ${encoded.length} bytes; at most ${ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES} are allowed.`);
  }
  if (encoded.length < MAGIC.length + 1 || !MAGIC.every((byte, index) => encoded[index] === byte)) {
    throw new AccountKeyCodecError(`The envelope doesn't start with ${ACCOUNT_KEY_MAGIC}.`);
  }
  const kind = encoded[MAGIC.length];
  const count = kind === SignatureKind.Der ? 2 : kind === SignatureKind.WebAuthn ? 6 : 0;
  if (count === 0) throw new AccountKeyCodecError(`${kind} is not a signature kind.`);
  const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
  const parts = [];
  let offset = MAGIC.length + 1;
  for (let index = 0; index < count; index++) {
    if (encoded.length - offset < 4) throw new AccountKeyCodecError(`The envelope ends before part ${index + 1}'s length.`);
    const length = view.getUint32(offset);
    if (length === 0 || length > ACCOUNT_KEY_MAXIMUM_PART_BYTES) {
      throw new AccountKeyCodecError(`Part ${index + 1} must be 1 to ${ACCOUNT_KEY_MAXIMUM_PART_BYTES} bytes.`);
    }
    if (encoded.length - offset - 4 < length) throw new AccountKeyCodecError(`The envelope ends inside part ${index + 1}.`);
    parts.push(encoded.slice(offset + 4, offset + 4 + length));
    offset += 4 + length;
  }
  if (offset !== encoded.length) throw new AccountKeyCodecError('The envelope has bytes after its last part.');
  if (kind === SignatureKind.Der) return { kind, payload: parts[0], signature: parts[1] };
  let rpId;
  try {
    rpId = strictUtf8(parts[4]);
  } catch {
    throw new AccountKeyCodecError('The RP id is not UTF-8.');
  }
  if (!isRpId(rpId)) throw new AccountKeyCodecError('The RP id must be a lowercase DNS name.');
  if (parts[5].length !== SALT_BYTES) throw new AccountKeyCodecError(`The salt must be ${SALT_BYTES} bytes.`);
  return { kind, payload: parts[0], authenticatorData: parts[1], clientDataJson: parts[2], signature: parts[3], rpId, salt: parts[5] };
}

// ---------------------------------------------------------------------------------------------------------------
// Entry

/**
 * Writes an entry as the payload its signer signs. An entry is { accountId, seq, prev, operation, signer }:
 * - `operation` is { op, ...fields }, with op one of genesis, add-device, remove-device, add-recovery, remove-recovery,
 *   link, unlink, mark-compromised and reset-devices, and the fields named as in {@link decodeAccountKeyEntry};
 * - `signer` is { deviceFingerprint } or { rpId, credentialId }.
 *
 * Throws {@link AccountKeyCodecError} naming the first field out of its form.
 */
export function encodeAccountKeyEntry(entry) {
  const problem = entryProblem(entry);
  if (problem) throw new AccountKeyCodecError(problem);
  const lines = ['account:' + entry.accountId, 'seq:' + String(entry.seq), 'prev:' + entry.prev, 'op:' + entry.operation.op,
    ...operationLines(entry.operation), 'signer:' + signerText(entry.signer)];
  lines.forEach((line, index) => {
    if (FORBIDDEN_CHARACTER.test(line)) throw new AccountKeyCodecError(`Field ${index + 1} contains a control character or a line or paragraph separator.`);
    if (LONE_SURROGATE.test(line)) throw new AccountKeyCodecError(`Field ${index + 1} is not valid text (a lone surrogate).`);
  });
  return utf8(ACCOUNT_KEY_TAG + '\n' + lines.join('\n'));
}

/**
 * Reads a payload into an entry: { accountId, seq, prev, operation, signer }. The operation's fields are:
 * - genesis: device, level; add-device: device; reset-devices: device, cancelledSeq. A device is
 *   { deviceSpki, requestSpki, name, protection }, both keys as canonical SubjectPublicKeyInfo bytes;
 * - remove-device: fingerprint, reason ('retired' or 'compromised'), compromisedSince (null for retired);
 * - add-recovery: rpTag, credentialId, coseKey; remove-recovery: rpTag, credentialId;
 * - link: domainTag, handleTag, nonce; unlink: domainTag;
 * - mark-compromised: fingerprint, since;
 * - settle: forkSeq (at least 1), discardedHash (lowercase hex).
 *
 * Whole numbers are as {@link wholeNumber} gives them. Throws {@link AccountKeyCodecError} for anything but the one
 * encoding of valid fields: the payload is parsed, encoded again and compared byte for byte.
 */
export function decodeAccountKeyEntry(payload) {
  if (!(payload instanceof Uint8Array)) throw new TypeError('A payload is a Uint8Array.');
  let text;
  try {
    text = strictUtf8(payload);
  } catch {
    throw new AccountKeyCodecError('The payload is not UTF-8.');
  }
  // Only U+000A separates lines; every other line break is a character a field may not hold.
  const lines = text.split('\n');
  if (lines[0] !== ACCOUNT_KEY_TAG) throw new AccountKeyCodecError(`The payload is not tagged ${ACCOUNT_KEY_TAG}.`);
  const reader = new FieldReader(lines);
  const accountId = reader.next('account');
  const seqText = reader.next('seq');
  const prev = reader.next('prev');
  const op = reader.next('op');
  if (reader.problem) throw new AccountKeyCodecError(reader.problem);
  const seq = decimal(seqText);
  if (seq === null) throw new AccountKeyCodecError('seq is not a decimal in its one spelling.');
  if (!OPS.includes(op)) throw new AccountKeyCodecError('The op is not an operation.');
  const operation = readOperation(op, reader);
  const signerLine = reader.next('signer');
  if (reader.problem) throw new AccountKeyCodecError(reader.problem);
  if (!reader.atEnd) throw new AccountKeyCodecError('The payload has lines after signer.');
  const signer = parseSigner(signerLine);
  if (!signer) throw new AccountKeyCodecError('signer is neither a fingerprint nor passkey:<rp id>:<credential id>.');
  const entry = { accountId, seq, prev, operation, signer };
  if (!same(encodeAccountKeyEntry(entry), payload)) throw new AccountKeyCodecError('The payload is not in its one encoding.');
  return entry;
}

class FieldReader {
  constructor(lines) {
    this.lines = lines;
    this.index = 1;
    this.problem = null;
  }

  get atEnd() {
    return this.index >= this.lines.length;
  }

  next(key) {
    if (this.problem) return '';
    if (this.atEnd) {
      this.problem = `The payload ends before ${key}.`;
      return '';
    }
    const line = this.lines[this.index];
    if (!line.startsWith(key + ':')) {
      this.problem = `Expected ${key} at line ${this.index + 1}.`;
      return '';
    }
    this.index++;
    return line.slice(key.length + 1);
  }
}

function readOperation(op, reader) {
  const fail = (message) => {
    throw new AccountKeyCodecError(reader.problem ?? message);
  };
  switch (op) {
    case 'genesis':
    case 'add-device':
    case 'reset-devices': {
      const device = readDevice(reader);
      if (op === 'add-device') return { op, device };
      if (op === 'genesis') {
        const level = reader.next('level');
        if (reader.problem) fail();
        if (!LEVELS.includes(level)) fail('level is not dev, test or prod.');
        return { op, device, level };
      }
      const cancelled = reader.next('cancelled');
      if (reader.problem) fail();
      const cancelledSeq = decimal(cancelled);
      if (cancelledSeq === null) fail('cancelled is not a decimal in its one spelling.');
      return { op, device, cancelledSeq };
    }
    case 'remove-device': {
      const fingerprint = reader.next('fingerprint');
      const reason = reader.next('reason');
      const since = reader.next('since');
      if (reader.problem) fail();
      if (!REASONS.includes(reason)) fail('reason is neither retired nor compromised.');
      if (reason === 'retired') {
        if (since.length !== 0) fail('A key removed as retired has no since time.');
        return { op, fingerprint, reason, compromisedSince: null };
      }
      const compromisedSince = decimal(since);
      if (compromisedSince === null) fail('A key removed as compromised needs since, a decimal Unix time in seconds.');
      return { op, fingerprint, reason, compromisedSince };
    }
    case 'add-recovery':
    case 'remove-recovery': {
      const rpTag = reader.next('rptag');
      const credential = reader.next('credential');
      const coseKeyText = op === 'add-recovery' ? reader.next('cosekey') : null;
      if (reader.problem) fail();
      const credentialId = strictB64urlDecode(credential);
      if (!credentialId) fail('credential must be base64url without padding.');
      if (op === 'remove-recovery') return { op, rpTag, credentialId };
      const coseKey = strictB64urlDecode(coseKeyText);
      if (!coseKey) fail('cosekey must be base64url without padding.');
      return { op, rpTag, credentialId, coseKey };
    }
    case 'link': {
      const domainTag = reader.next('domaintag');
      const handleTag = reader.next('handletag');
      const nonce = reader.next('nonce');
      if (reader.problem) fail();
      return { op, domainTag, handleTag, nonce };
    }
    case 'unlink': {
      const domainTag = reader.next('domaintag');
      if (reader.problem) fail();
      return { op, domainTag };
    }
    case 'settle': {
      const forkText = reader.next('forkseq');
      const discardedHash = reader.next('discarded');
      if (reader.problem) fail();
      const forkSeq = decimal(forkText);
      if (forkSeq === null) fail('forkseq is not a decimal in its one spelling.');
      return { op, forkSeq, discardedHash };
    }
    default: {
      const fingerprint = reader.next('fingerprint');
      const sinceText = reader.next('since');
      if (reader.problem) fail();
      const since = decimal(sinceText);
      if (since === null) fail('since is not a decimal in its one spelling.');
      return { op, fingerprint, since };
    }
  }
}

function readDevice(reader) {
  const device = reader.next('device');
  const request = reader.next('request');
  const name = reader.next('name');
  const protection = reader.next('protection');
  if (reader.problem) throw new AccountKeyCodecError(reader.problem);
  const deviceSpki = strictB64urlDecode(device);
  const requestSpki = strictB64urlDecode(request);
  if (!deviceSpki || !requestSpki) throw new AccountKeyCodecError('device and request must be base64url without padding.');
  if (!PROTECTIONS.includes(protection)) throw new AccountKeyCodecError('protection is not software, hardware or strongbox.');
  return { deviceSpki, requestSpki, name, protection };
}

function parseSigner(text) {
  if (isHex64(text)) return { deviceFingerprint: text };
  if (!text.startsWith('passkey:')) return null;
  const rest = text.slice('passkey:'.length);
  const colon = rest.indexOf(':');
  if (colon < 0) return null;
  const rpId = rest.slice(0, colon);
  const credentialId = strictB64urlDecode(rest.slice(colon + 1));
  return isRpId(rpId) && credentialId ? { rpId, credentialId } : null;
}

function signerText(signer) {
  return isPasskey(signer) ? `passkey:${signer.rpId}:${b64urlEncode(signer.credentialId)}` : signer.deviceFingerprint;
}

function isPasskey(signer) {
  return signer?.rpId !== undefined && signer?.rpId !== null;
}

function operationLines(operation) {
  switch (operation.op) {
    case 'genesis':
      return [...deviceLines(operation.device), 'level:' + operation.level];
    case 'add-device':
      return deviceLines(operation.device);
    case 'remove-device':
      return ['fingerprint:' + operation.fingerprint, 'reason:' + operation.reason,
        'since:' + (operation.compromisedSince === null ? '' : String(operation.compromisedSince))];
    case 'add-recovery':
      return ['rptag:' + operation.rpTag, 'credential:' + b64urlEncode(operation.credentialId), 'cosekey:' + b64urlEncode(operation.coseKey)];
    case 'remove-recovery':
      return ['rptag:' + operation.rpTag, 'credential:' + b64urlEncode(operation.credentialId)];
    case 'link':
      return ['domaintag:' + operation.domainTag, 'handletag:' + operation.handleTag, 'nonce:' + operation.nonce];
    case 'unlink':
      return ['domaintag:' + operation.domainTag];
    case 'mark-compromised':
      return ['fingerprint:' + operation.fingerprint, 'since:' + String(operation.since)];
    case 'settle':
      return ['forkseq:' + String(operation.forkSeq), 'discarded:' + operation.discardedHash];
    default:
      return [...deviceLines(operation.device), 'cancelled:' + String(operation.cancelledSeq)];
  }
}

function deviceLines(device) {
  return ['device:' + b64urlEncode(device.deviceSpki), 'request:' + b64urlEncode(device.requestSpki), 'name:' + device.name,
    'protection:' + device.protection];
}

// The first field out of its form, or null. The same checks, in the same order, as the C# codec's Check.
function entryProblem(entry) {
  if (!entry || typeof entry !== 'object' || !entry.operation || !entry.signer) return 'An entry has an account, seq, prev, operation and signer.';
  if (!isHex64(entry.accountId)) return 'account must be a fingerprint: 64 lowercase hex characters.';
  if (!isWhole(entry.seq)) return 'seq is a whole number from 0 to 2^63 - 1.';
  if (typeof entry.prev !== 'string' || (Number(entry.seq) === 0 ? entry.prev.length !== 0 : !isHex64(entry.prev))) {
    return 'prev is empty at seq 0, and otherwise the SHA-256 of the previous envelope in lowercase hex.';
  }
  const operation = entry.operation;
  if (!OPS.includes(operation.op)) return 'Not an operation.';
  if ((operation.op === 'genesis') !== (Number(entry.seq) === 0)) return 'genesis is the entry at seq 0, and only it.';
  const signer = entry.signer;
  if (isPasskey(signer) ? !isRpId(signer.rpId) || !credentialInForm(signer.credentialId) : !isHex64(signer.deviceFingerprint)) {
    return 'signer must be a fingerprint, or a passkey with a lowercase RP id and a credential id.';
  }
  switch (operation.op) {
    case 'genesis':
      return LEVELS.includes(operation.level) ? deviceProblem(operation.device) : 'level is not dev, test or prod.';
    case 'add-device':
      return deviceProblem(operation.device);
    case 'remove-device':
      if (!isHex64(operation.fingerprint)) return 'fingerprint must be 64 lowercase hex characters.';
      if (!REASONS.includes(operation.reason)) return 'reason is not a removal reason.';
      if ((operation.reason === 'compromised') !== (operation.compromisedSince !== null && operation.compromisedSince !== undefined)
        || (operation.reason === 'compromised' && !isWhole(operation.compromisedSince))) {
        return 'A compromised removal has a since time (a non-negative Unix time in seconds), and a retired one has none.';
      }
      return null;
    case 'add-recovery':
      if (!isHex64(operation.rpTag)) return 'rptag must be 64 lowercase hex characters.';
      if (!credentialInForm(operation.credentialId)) return `credential must be 1 to ${MAXIMUM_CREDENTIAL_BYTES} bytes.`;
      if (!(operation.coseKey instanceof Uint8Array) || operation.coseKey.length === 0 || operation.coseKey.length > MAXIMUM_COSE_KEY_BYTES) {
        return `cosekey must be 1 to ${MAXIMUM_COSE_KEY_BYTES} bytes.`;
      }
      return coseKeyProblem(operation.coseKey);
    case 'remove-recovery':
      if (!isHex64(operation.rpTag)) return 'rptag must be 64 lowercase hex characters.';
      return credentialInForm(operation.credentialId) ? null : `credential must be 1 to ${MAXIMUM_CREDENTIAL_BYTES} bytes.`;
    case 'link':
      if (!isHex64(operation.domainTag) || !isHex64(operation.handleTag)) return 'domaintag and handletag must be 64 lowercase hex characters.';
      return isNonce(operation.nonce) ? null : 'nonce must be 16 to 128 base64url characters.';
    case 'unlink':
      return isHex64(operation.domainTag) ? null : 'domaintag must be 64 lowercase hex characters.';
    case 'mark-compromised':
      if (!isHex64(operation.fingerprint)) return 'fingerprint must be 64 lowercase hex characters.';
      return isWhole(operation.since) ? null : 'since is a whole number from 0 to 2^63 - 1.';
    case 'settle':
      if (!isWhole(operation.forkSeq) || operation.forkSeq < 1) return 'forkseq must be at least 1: two branches always share genesis.';
      return isHex64(operation.discardedHash) ? null : 'discarded must be 64 lowercase hex characters.';
    default:
      return isWhole(operation.cancelledSeq) ? deviceProblem(operation.device) : 'cancelled is a whole number from 0 to 2^63 - 1.';
  }
}

function deviceProblem(device) {
  if (!device || !isCanonicalKey(device.deviceSpki) || !isCanonicalKey(device.requestSpki)) {
    return 'device and request must be P-256 public keys in canonical DER SubjectPublicKeyInfo form.';
  }
  if (same(device.deviceSpki, device.requestSpki)) return 'The request key must be a different key from the device key.';
  if (!isName(device.name)) return `name must be 1 to ${MAXIMUM_NAME_LENGTH} code points, with no Unicode White_Space at either end.`;
  if (/[\u2028\u2029]/.test(device.name)) {
    return 'name may not contain a line or paragraph separator (U+2028, U+2029): a screen could show one name as two lines.';
  }
  return PROTECTIONS.includes(device.protection) ? null : 'protection is not software, hardware or strongbox.';
}

// 1 to 64 code points (not UTF-16 units, not bytes), no lone surrogate, and no White_Space first or last.
function isName(name) {
  if (typeof name !== 'string' || LONE_SURROGATE.test(name)) return false;
  const points = Array.from(name, (character) => character.codePointAt(0));
  return points.length > 0 && points.length <= MAXIMUM_NAME_LENGTH && !WHITE_SPACE.has(points[0]) && !WHITE_SPACE.has(points.at(-1));
}

function isCanonicalKey(spki) {
  if (!(spki instanceof Uint8Array)) return false;
  try {
    return same(canonicalSpki(spki), spki);
  } catch {
    return false;
  }
}

function credentialInForm(credentialId) {
  return credentialId instanceof Uint8Array && credentialId.length > 0 && credentialId.length <= MAXIMUM_CREDENTIAL_BYTES;
}

// ---------------------------------------------------------------------------------------------------------------
// Signatures

/**
 * The one form a device key's signature takes in an envelope: strict DER with S replaced by n - S when S is above n/2.
 * Both forms verify, so a writer passes whatever its ECDSA library made through this. Throws for bytes that aren't a
 * strict DER signature with both integers in [1, n-1].
 */
export function canonicalizeSignature(der) {
  const integers = derIntegers(der);
  if (!integers || integers[0] >= ORDER || integers[1] >= ORDER) throw new AccountKeyCodecError('The bytes are not a strict DER P-256 ECDSA signature.');
  const [r, s] = integers;
  const low = s > ORDER >> 1n ? ORDER - s : s;
  const encode = (value) => {
    let hex = value.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    if (parseInt(hex.slice(0, 2), 16) & 0x80) hex = '00' + hex;
    return [0x02, hex.length / 2, ...hex.match(/../g).map((pair) => parseInt(pair, 16))];
  };
  const body = [...encode(r), ...encode(low)];
  return Uint8Array.from([0x30, body.length, ...body]);
}

// r and s of a strict DER signature, or null.
function derIntegers(der) {
  if (!(der instanceof Uint8Array) || der.length < 8 || der[0] !== 0x30 || der[1] >= 0x80 || der[1] !== der.length - 2) return null;
  const values = [];
  let position = 2;
  for (let i = 0; i < 2; i++) {
    if (position + 2 > der.length || der[position] !== 0x02) return null;
    const length = der[position + 1];
    const start = position + 2;
    if (length === 0 || length > 33 || start + length > der.length) return null;
    if ((der[start] & 0x80) !== 0 || (der[start] === 0 && (length === 1 || (der[start + 1] & 0x80) === 0))) return null;
    const value = BigInt('0x' + toHex(der.subarray(start, start + length)));
    if (value === 0n) return null;
    values.push(value);
    position = start + length;
  }
  return position === der.length ? values : null;
}

// ---------------------------------------------------------------------------------------------------------------
// State

const INTERNAL = Symbol('account key state');

/**
 * What a verified chain says at its head. Built by {@link verifyAccountKeyChain}; read-only to everyone else.
 *
 * - `accountId`, `level`, `headSeq`, `headHash`;
 * - `devices`: a Map from device key fingerprint to { key, addedSeq } for each current device, where key is
 *   { deviceSpki, requestSpki, name, protection, deviceFingerprint, requestFingerprint };
 * - `recoveries`: the current recovery passkeys, each { rpTag, credentialId, coseKey, addedSeq };
 * - `links`: a Map from domain tag to { domainTag, handleTag, nonce, linkedSeq }.
 */
export class AccountKeyState {
  #keys = new Map();
  #devices = new Map();
  #recoveries = new Map();
  #links = new Map();
  #hashes = [];
  #listed = new Map();

  constructor(token, accountId, level) {
    if (token !== INTERNAL) throw new TypeError('An AccountKeyState comes from verifyAccountKeyChain.');
    Object.defineProperty(this, 'accountId', { value: accountId, enumerable: true });
    Object.defineProperty(this, 'level', { value: level, enumerable: true });
    Object.defineProperty(this, INTERNAL, { value: this.#mutators(), enumerable: false });
    // A state can be shared (the key history reader hands its cached one to every cache hit), so a caller can't add
    // or replace a member for the next caller; the private fields stay usable (bam.js#49 review).
    Object.freeze(this);
  }

  /** The seq of the last entry. */
  get headSeq() {
    return this.#hashes.length - 1;
  }

  /** The hash of the last envelope: what the next entry carries as prev. */
  get headHash() {
    return this.#hashes.at(-1);
  }

  /**
   * The current device keys, by device key fingerprint. Each call hands out its own copies of the key bytes: a state can
   * be shared, as the key history reader shares its cached one, so a caller's write must not reach the next caller
   * (bam.js#49).
   */
  get devices() {
    return new Map([...this.#devices].map(([fingerprint, device]) => [fingerprint, Object.freeze({ key: copyDevice(device.key), addedSeq: device.addedSeq })]));
  }

  /** The current recovery passkeys, each with its own copies of the credential id and COSE key (bam.js#49). */
  get recoveries() {
    return [...this.#recoveries.values()].map(copyRecovery);
  }

  /** The linked domains, by domain tag. */
  get links() {
    return new Map(this.#links);
  }

  /**
   * The status of a device or request key at the head: { kind, role, addedSeq, reason, compromisedSince, removedSeq },
   * kind 'current', 'removed' or 'unknown' and role 'device' or 'request' (null when unknown). For a removed key the
   * latest removal decides, so mark-compromised overrides an earlier retired; removedSeq stays the removal's seq.
   */
  keyStatusAt(fingerprint) {
    const record = this.#keys.get(fingerprint);
    if (!record) return { kind: 'unknown', role: null, addedSeq: -1, reason: null, compromisedSince: null, removedSeq: null };
    const removal = record.removal;
    return removal
      ? { kind: 'removed', role: record.role, addedSeq: record.addedSeq, reason: removal.reason, compromisedSince: removal.compromisedSince, removedSeq: removal.removedSeq }
      : { kind: 'current', role: record.role, addedSeq: record.addedSeq, reason: null, compromisedSince: null, removedSeq: null };
  }

  /** The device the genesis or add-device entry at seq listed, current or not; null when that entry listed none. */
  deviceListedAt(seq) {
    const device = this.#listed.get(Number(seq));
    return device ? copyDevice(device) : null;
  }

  /** The hash of the envelope at seq, or null when the chain has no such entry. */
  hashAt(seq) {
    const index = typeof seq === 'bigint' ? (seq <= BigInt(this.#hashes.length) ? Number(seq) : -1) : seq;
    return Number.isInteger(index) && index >= 0 && index < this.#hashes.length ? this.#hashes[index] : null;
  }

  /**
   * Checks a certificate's chainRef ({ accountId, seq, envelopeHash }) against this chain, for the key it speaks for
   * and its role ('device' or 'request'). Answers a {@link ChainRefResolution}. Whether the key is still current is
   * {@link keyStatusAt}'s question, not this one's.
   */
  resolveChainRef(reference, keyFingerprint, role) {
    if (reference?.accountId !== this.accountId) return ChainRefResolution.WrongAccount;
    const hash = this.hashAt(reference.seq);
    if (hash === null) return ChainRefResolution.NoSuchEntry;
    if (hash !== reference.envelopeHash) return ChainRefResolution.HashMismatch;
    const status = this.keyStatusAt(keyFingerprint);
    return status.kind !== 'unknown' && status.role === role && status.addedSeq === Number(reference.seq)
      ? ChainRefResolution.Resolved
      : ChainRefResolution.KeyNotListedThere;
  }

  #mutators() {
    const recoveryKey = (rpTag, credentialId) => rpTag + ':' + b64urlEncode(credentialId);
    return {
      keys: this.#keys,
      devices: this.#devices,
      links: this.#links,
      recorded: (hash) => this.#hashes.push(hash),
      addDevice: (device, seq) => {
        this.#devices.set(device.deviceFingerprint, Object.freeze({ key: device, addedSeq: seq }));
        this.#listed.set(seq, device);
        this.#keys.set(device.deviceFingerprint, { role: 'device', addedSeq: seq, deviceFingerprint: device.deviceFingerprint, protection: device.protection, removal: null });
        this.#keys.set(device.requestFingerprint, { role: 'request', addedSeq: seq, deviceFingerprint: device.deviceFingerprint, protection: device.protection, removal: null });
      },
      removeDevice: (fingerprint, reason, compromisedSince, seq) => {
        const device = this.#devices.get(fingerprint);
        this.#devices.delete(fingerprint);
        const removal = { reason, compromisedSince, removedSeq: seq };
        this.#keys.get(fingerprint).removal = removal;
        this.#keys.get(device.key.requestFingerprint).removal = removal;
      },
      markCompromised: (fingerprint, since) => {
        for (const record of this.#keys.values()) {
          if (record.deviceFingerprint === fingerprint) record.removal = { reason: 'compromised', compromisedSince: since, removedSeq: record.removal.removedSeq };
        }
      },
      recoveries: this.#recoveries,
      hasRecovery: (rpTag, credentialId) => this.#recoveries.has(recoveryKey(rpTag, credentialId)),
      addRecovery: (recovery) => this.#recoveries.set(recoveryKey(recovery.rpTag, recovery.credentialId), Object.freeze(recovery)),
      removeRecovery: (rpTag, credentialId) => this.#recoveries.delete(recoveryKey(rpTag, credentialId)),
    };
  }
}

// A device as a state hands it out: frozen, with its own copies of the key bytes (bam.js#49). A Uint8Array can't be
// frozen, so a copy per caller is what keeps one caller's write from reaching another.
function copyDevice(device) {
  return Object.freeze({ ...device, deviceSpki: new Uint8Array(device.deviceSpki), requestSpki: new Uint8Array(device.requestSpki) });
}

// A recovery passkey as a state hands it out, with its own copies of the credential id and COSE key (bam.js#49).
function copyRecovery(recovery) {
  return Object.freeze({ ...recovery, credentialId: new Uint8Array(recovery.credentialId), coseKey: new Uint8Array(recovery.coseKey) });
}

// Applies one device-signed entry's rules to the state (AccountKeyFolder in C#). Returns null, or [code, message].
function fold(state, entry, signer) {
  const inner = state[INTERNAL];
  const operation = entry.operation;
  const seq = entry.seq;
  const softwareReachesPast = (target) => signer.protection === 'software' && inner.keys.get(target)?.protection !== 'software';
  switch (operation.op) {
    case 'genesis':
      inner.addDevice(operation.device, seq);
      return null;
    case 'add-device':
      if (signer.protection === 'software') return [AccountKeyRefusal.SoftwareKeyCannotAddDevice, "A Software device key can't sign add-device (D8)."];
      if (inner.keys.has(operation.device.deviceFingerprint) || inner.keys.has(operation.device.requestFingerprint)) {
        return [AccountKeyRefusal.KeyAlreadyListed, 'add-device lists a key the chain already listed; a removed key never comes back.'];
      }
      inner.addDevice(operation.device, seq);
      return null;
    case 'remove-device':
      if (!inner.devices.has(operation.fingerprint)) return [AccountKeyRefusal.UnknownKey, "remove-device names a key that isn't a current device key."];
      if (softwareReachesPast(operation.fingerprint)) return [AccountKeyRefusal.SoftwareKeyCannotRemoveHardware, 'A Software device key may remove only Software keys (D8).'];
      inner.removeDevice(operation.fingerprint, operation.reason, operation.compromisedSince, seq);
      return null;
    case 'mark-compromised': {
      const status = state.keyStatusAt(operation.fingerprint);
      if (status.kind !== 'removed' || status.role !== 'device') return [AccountKeyRefusal.UnknownKey, "mark-compromised names a key that isn't a removed device key."];
      if (softwareReachesPast(operation.fingerprint)) {
        return [AccountKeyRefusal.SoftwareKeyCannotRemoveHardware, 'A Software device key may mark only Software keys compromised (D8).'];
      }
      return tighten(state, operation, status);
    }
    case 'add-recovery':
    case 'remove-recovery':
      if (signer.protection === 'software') return [AccountKeyRefusal.SoftwareKeyCannotChangeRecovery, `A Software device key can't sign ${operation.op}.`];
      return changeRecovery(state, operation, seq);
    case 'link':
      if (inner.links.has(operation.domainTag)) return [AccountKeyRefusal.DomainAlreadyLinked, 'link names a domain already linked.'];
      inner.links.set(operation.domainTag, Object.freeze({ domainTag: operation.domainTag, handleTag: operation.handleTag, nonce: operation.nonce, linkedSeq: seq }));
      return null;
    case 'unlink':
      if (!inner.links.has(operation.domainTag)) return [AccountKeyRefusal.DomainNotLinked, "unlink names a domain that isn't linked."];
      inner.links.delete(operation.domainTag);
      return null;
    case 'settle':
      return [AccountKeyRefusal.BadSettle, 'Only a recovery passkey settles a fork (D4).'];
    default:
      return [AccountKeyRefusal.NotYetSupported, `${operation.op} is checked by part C's delay rules, which aren't here yet (bam.protocol#253).`];
  }
}

// add-recovery and remove-recovery, once the signer may sign them. Returns null once applied, or [code, message].
function changeRecovery(state, operation, seq) {
  const inner = state[INTERNAL];
  if (operation.op === 'add-recovery') {
    if (recoveryPublicKey(operation.coseKey) === null) return [AccountKeyRefusal.UnsupportedRecoveryKey, "A recovery passkey's key must be ES256 on P-256."];
    if (inner.hasRecovery(operation.rpTag, operation.credentialId)) return [AccountKeyRefusal.RecoveryAlreadyListed, 'add-recovery lists a passkey already listed.'];
    inner.addRecovery({ rpTag: operation.rpTag, credentialId: operation.credentialId, coseKey: operation.coseKey, addedSeq: seq });
    return null;
  }
  if (!inner.hasRecovery(operation.rpTag, operation.credentialId)) return [AccountKeyRefusal.UnknownRecovery, "remove-recovery names a passkey that isn't listed."];
  inner.removeRecovery(operation.rpTag, operation.credentialId);
  return null;
}

// mark-compromised only ever moves a compromise earlier.
function tighten(state, operation, status) {
  if (status.reason === 'compromised' && operation.since >= status.compromisedSince) {
    return [AccountKeyRefusal.WouldLoosenRemoval, `The key is already compromised since ${status.compromisedSince}; mark-compromised can only move that earlier.`];
  }
  state[INTERNAL].markCompromised(operation.fingerprint, operation.since);
  return null;
}

// Checks a passkey-signed envelope, in the spec's order. Returns { recovery } for the recovery that signed, or
// { refusal: [code, message] }. Every byte but the signature is signed or bound to something signed, and the
// signature has one form, so the envelope has one encoding and one hash.
async function checkPasskey(envelope, entry, state, policy) {
  const no = (code, message) => ({ refusal: [code, message] });
  if (envelope.kind !== SignatureKind.WebAuthn) return no(AccountKeyRefusal.WrongSignatureKind, "A recovery passkey's signature is carried as a WebAuthn assertion.");
  const rpId = envelope.rpId;
  if (rpId !== entry.signer.rpId) return no(AccountKeyRefusal.BadAssertion, "The envelope's RP id isn't the signer line's RP id.");
  if (!policy.allowsRpId(rpId)) return no(AccountKeyRefusal.RpIdNotAllowed, `The RP id ${rpId} isn't a relying party of this level.`);
  // The private map, not the copying getter: verification shouldn't copy every recovery's keys per passkey entry.
  const listed = [...state[INTERNAL].recoveries.values()].filter((recovery) => same(recovery.credentialId, entry.signer.credentialId));
  if (listed.length === 0) return no(AccountKeyRefusal.UnknownRecovery, "The signer isn't a listed recovery passkey.");
  const tag = await rpTag(envelope.salt, rpId);
  const recovery = listed.find((candidate) => candidate.rpTag === tag);
  if (!recovery) return no(AccountKeyRefusal.RpTagMismatch, "The salt and RP id don't give the listed recovery passkey's rptag.");
  const { clientData, problem } = readClientData(envelope.clientDataJson);
  if (!clientData) return no(AccountKeyRefusal.BadAssertion, problem);
  if (clientData.type !== TYPE_GET) return no(AccountKeyRefusal.BadAssertion, "clientDataJSON's type isn't webauthn.get.");
  if (clientData.challenge !== await challengeFor(envelope.payload)) {
    return no(AccountKeyRefusal.BadAssertion, "clientDataJSON's challenge isn't the payload's challenge.");
  }
  if (clientData.crossOrigin) return no(AccountKeyRefusal.BadAssertion, 'The assertion ran in a cross-origin frame.');
  if (!policy.allowsOrigin(rpId, clientData.origin)) {
    return no(AccountKeyRefusal.OriginNotAllowed, `The origin ${printable(clientData.origin)} isn't allowed for ${rpId}.`);
  }
  const read = readAssertionAuthenticatorData(envelope.authenticatorData);
  if (!read.authenticatorData) return no(AccountKeyRefusal.BadAssertion, read.problem);
  const data = read.authenticatorData;
  if (!same(data.rpIdHash, new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(rpId))))) {
    return no(AccountKeyRefusal.BadAssertion, "authenticatorData's rpIdHash isn't the SHA-256 of the RP id.");
  }
  if (!data.userPresent || !data.userVerified) return no(AccountKeyRefusal.BadAssertion, 'authenticatorData must have both UP and UV set.');
  if (!data.extensionsAreAMap) return no(AccountKeyRefusal.BadAssertion, "authenticatorData's extensions aren't a CBOR map.");
  if (!isCanonicalSignature(envelope.signature)) return no(AccountKeyRefusal.NonCanonicalSignature, "The passkey's signature is not strict DER with a low S.");
  const key = recoveryPublicKey(recovery.coseKey);
  const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', envelope.clientDataJson));
  const signed = new Uint8Array(envelope.authenticatorData.length + clientHash.length);
  signed.set(envelope.authenticatorData, 0);
  signed.set(clientHash, envelope.authenticatorData.length);
  if (key === null || !(await verify(key, signed, envelope.signature))) {
    return no(AccountKeyRefusal.BadSignature, "The assertion's signature doesn't verify under the recovery passkey's key.");
  }
  return { recovery };
}

// Applies what a recovery passkey may sign. Returns null once applied, or [code, message].
function foldPasskey(state, entry) {
  const inner = state[INTERNAL];
  const operation = entry.operation;
  switch (operation.op) {
    case 'remove-device':
      if (!inner.devices.has(operation.fingerprint)) return [AccountKeyRefusal.UnknownKey, "remove-device names a key that isn't a current device key."];
      if (inner.devices.size === 1) return [AccountKeyRefusal.PasskeyCannotRemoveLastDevice, "A recovery passkey can't remove the last current device key."];
      inner.removeDevice(operation.fingerprint, operation.reason, operation.compromisedSince, entry.seq);
      return null;
    case 'mark-compromised': {
      const status = state.keyStatusAt(operation.fingerprint);
      if (status.kind !== 'removed' || status.role !== 'device') return [AccountKeyRefusal.UnknownKey, "mark-compromised names a key that isn't a removed device key."];
      return tighten(state, operation, status);
    }
    case 'settle':
      if (operation.forkSeq >= entry.seq) return [AccountKeyRefusal.BadSettle, 'settle names a fork at or after its own seq.'];
      if (state.hashAt(operation.forkSeq) === operation.discardedHash) return [AccountKeyRefusal.BadSettle, "settle discards the chain's own entry at the fork."];
      return null;
    case 'add-device':
    case 'reset-devices':
      return [AccountKeyRefusal.NotYetSupported, `A passkey-signed ${operation.op} is delayed, and part C's delay rules aren't here yet (bam.protocol#253).`];
    default:
      return [AccountKeyRefusal.PasskeyCannotSign, `A recovery passkey can't sign ${operation.op}.`];
  }
}

// Text from a caller, safe to put in a message: control, format and separator characters escaped, and cut to a length.
function printable(text, limit = 200) {
  const points = Array.from(text);
  const shown = points.slice(0, limit).map((character) => (character !== ' ' && /[\p{C}\p{Z}]/u.test(character)
    ? '\\u' + character.codePointAt(0).toString(16).padStart(4, '0')
    : character)).join('');
  return shown + (points.length > limit ? '...' : '');
}

// ---------------------------------------------------------------------------------------------------------------
// Verifier

/**
 * Checks a verifier's options: { level, maximumEntries, maximumEnvelopeBytes, relyingParties }. Throws for a level that
 * isn't dev, test or prod (there is no default), a limit out of range, or relyingParties that isn't a
 * {@link RelyingPartyPolicy} for the same level. Without relyingParties, every passkey-signed entry is refused as
 * RpIdNotAllowed.
 */
export function accountKeyChainOptions(options) {
  const level = options?.level;
  if (!LEVELS.includes(level)) throw new RangeError('The level is dev, test or prod; a verifier has no default level.');
  const relyingParties = options.relyingParties ?? RelyingPartyPolicy.NONE;
  if (!(relyingParties instanceof RelyingPartyPolicy)) throw new TypeError('relyingParties must be a RelyingPartyPolicy.');
  if (relyingParties.level !== null && relyingParties.level !== level) {
    throw new RangeError(`The relying-party policy is for ${relyingParties.level}; the verifier accepts ${level} chains.`);
  }
  const maximumEntries = options.maximumEntries ?? ACCOUNT_KEY_MAXIMUM_ENTRIES;
  const maximumEnvelopeBytes = options.maximumEnvelopeBytes ?? ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES;
  if (!Number.isSafeInteger(maximumEntries) || maximumEntries < 1) throw new RangeError('maximumEntries must be at least 1.');
  if (!Number.isSafeInteger(maximumEnvelopeBytes) || maximumEnvelopeBytes < 1 || maximumEnvelopeBytes > ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES) {
    throw new RangeError(`maximumEnvelopeBytes must be 1 to ${ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES}.`);
  }
  return Object.freeze({ level, maximumEntries, maximumEnvelopeBytes, relyingParties });
}

/**
 * Verifies a chain from genesis: `envelopes` is the encoded envelopes in order, genesis first, and `options` is
 * { level, maximumEntries, maximumEnvelopeBytes, relyingParties } with the level required. Resolves to { verified: true, state } with
 * the {@link AccountKeyState} at the head, or { verified: false, code, seq, message } for the first entry that breaks a
 * rule (seq -1 when the chain as a whole was refused). Bad input never rejects; bad options throw.
 */
export async function verifyAccountKeyChain(given, options) {
  const limits = accountKeyChainOptions(options);
  if (!Array.isArray(given) || given.length === 0) return refuse(AccountKeyRefusal.EmptyChain, -1, 'The chain has no entries.');
  if (given.length > limits.maximumEntries) {
    return refuse(AccountKeyRefusal.TooManyEntries, -1, `The chain has ${given.length} entries; at most ${limits.maximumEntries} are allowed.`);
  }
  // The verdict is about these bytes, whatever the caller does to its array or envelopes while this awaits.
  const envelopes = snapshot(given, limits);
  let state = null;
  let prev = '';
  for (let position = 0; position < envelopes.length; position++) {
    const encoded = envelopes[position];
    if (!(encoded instanceof Uint8Array) || encoded.length > limits.maximumEnvelopeBytes) {
      return refuse(AccountKeyRefusal.EnvelopeTooLarge, position, `The envelope is missing or larger than ${limits.maximumEnvelopeBytes} bytes.`);
    }
    let envelope;
    let entry;
    try {
      envelope = decodeAccountKeyEnvelope(encoded);
    } catch (error) {
      return refuse(AccountKeyRefusal.MalformedEnvelope, position, error.message);
    }
    try {
      entry = decodeAccountKeyEntry(envelope.payload);
    } catch (error) {
      return refuse(AccountKeyRefusal.MalformedEntry, position, error.message);
    }
    const operation = entry.operation;
    if (operation.device) {
      operation.device.deviceFingerprint = await sha256Hex(operation.device.deviceSpki);
      operation.device.requestFingerprint = await sha256Hex(operation.device.requestSpki);
      Object.freeze(operation.device);
    }
    const misplaced = place(entry, position, prev, state, limits.level);
    if (misplaced) return misplaced;
    if (isPasskey(entry.signer)) {
      if (state === null) return refuse(AccountKeyRefusal.PasskeyCannotSign, position, 'Genesis is signed by the device key it lists, never by a passkey.');
      const checked = await checkPasskey(envelope, entry, state, limits.relyingParties);
      if (checked.refusal) return refuse(checked.refusal[0], position, checked.refusal[1]);
      const broken = foldPasskey(state, entry);
      if (broken) return refuse(broken[0], position, broken[1]);
      prev = await sha256Hex(encoded);
      state[INTERNAL].recorded(prev);
      continue;
    }
    if (operation.op === 'reset-devices') {
      return refuse(AccountKeyRefusal.NotYetSupported, position, "reset-devices is checked by part C's delay rules, which aren't here yet (bam.protocol#253).");
    }
    const signer = signerOf(entry, state);
    if (signer.refusal) return refuse(signer.refusal[0], position, signer.refusal[1]);
    if (envelope.kind !== SignatureKind.Der) return refuse(AccountKeyRefusal.WrongSignatureKind, position, "A device key's signature is carried as DER.");
    if (!isCanonicalSignature(envelope.signature)) return refuse(AccountKeyRefusal.NonCanonicalSignature, position, 'The signature is not strict DER with a low S.');
    if (!(await verify(signer.key.deviceSpki, envelope.payload, envelope.signature))) {
      return refuse(AccountKeyRefusal.BadSignature, position, "The signature doesn't verify over the payload with the signer's device key.");
    }
    state ??= new AccountKeyState(INTERNAL, entry.accountId, operation.level);
    const broken = fold(state, entry, signer.key);
    if (broken) return refuse(broken[0], position, broken[1]);
    prev = await sha256Hex(encoded);
    state[INTERNAL].recorded(prev);
  }
  return { verified: true, state };
}

/**
 * A copy of a chain's envelopes, each envelope copied into a plain Uint8Array of its own, so verifying or judging it
 * can't be changed under it. (A Node Buffer's slice() is a view, so the copy is made with the constructor.)
 *
 * - A chain longer than `maximumEntries` is returned as it is, uncopied, for the verifier to refuse as TooManyEntries:
 *   an over-long push is never copied.
 * - Envelopes are copied by index up to the length read once here, never through the array's own iterator.
 * - An envelope that isn't a Uint8Array, or is over `maximumEnvelopeBytes`, becomes null, which the verifier refuses as
 *   EnvelopeTooLarge: the caller's object is never read again, so a resizable buffer can't shrink under the limit.
 */
export function snapshot(envelopes, { maximumEntries = ACCOUNT_KEY_MAXIMUM_ENTRIES, maximumEnvelopeBytes = ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES } = {}) {
  if (!Array.isArray(envelopes)) return envelopes;
  const count = envelopes.length;
  if (count > maximumEntries) return envelopes;
  const copies = new Array(count);
  for (let index = 0; index < count; index++) {
    const encoded = envelopes[index];
    copies[index] = encoded instanceof Uint8Array && encoded.length <= maximumEnvelopeBytes ? new Uint8Array(encoded) : null;
  }
  return copies;
}

function place(entry, position, prev, state, level) {
  if (entry.seq !== position) return refuse(AccountKeyRefusal.SeqOutOfOrder, position, `The entry at position ${position} says seq ${entry.seq}.`);
  if (position === 0) {
    // The codec lets only genesis sit at seq 0, so this is the genesis entry.
    const genesis = entry.operation;
    if (entry.accountId !== genesis.device.deviceFingerprint) {
      return refuse(AccountKeyRefusal.WrongAccount, position, "The account id is the genesis device key's fingerprint.");
    }
    return genesis.level === level
      ? null
      : refuse(AccountKeyRefusal.WrongLevel, position, `The chain is a ${genesis.level} chain; this host accepts ${level} chains.`);
  }
  if (entry.accountId !== state.accountId) return refuse(AccountKeyRefusal.WrongAccount, position, 'The entry names a different account.');
  return entry.prev === prev ? null : refuse(AccountKeyRefusal.BadPrev, position, "prev isn't the hash of the envelope before it.");
}

function signerOf(entry, state) {
  const fingerprint = entry.signer.deviceFingerprint;
  if (entry.operation.op === 'genesis') {
    return fingerprint === entry.operation.device.deviceFingerprint
      ? { key: entry.operation.device }
      : { refusal: [AccountKeyRefusal.SignerNotCurrent, 'The genesis entry is signed by the key it lists.'] };
  }
  const device = state[INTERNAL].devices.get(fingerprint);
  if (device) return { key: device.key };
  return state[INTERNAL].keys.get(fingerprint)?.role === 'request'
    ? { refusal: [AccountKeyRefusal.RequestKeyCannotSign, 'A request key never signs an entry (D7).'] }
    : { refusal: [AccountKeyRefusal.SignerNotCurrent, "The signer isn't a current device key."] };
}

function refuse(code, seq, message) {
  return { verified: false, code, seq, message };
}

// ---------------------------------------------------------------------------------------------------------------
// Text forms

/** 64 lowercase hex characters: a fingerprint, a SHA-256 or an HMAC-SHA256 tag. */
export function isHex64(text) {
  return typeof text === 'string' && /^[0-9a-f]{64}$/.test(text);
}

/** An RP id or a domain: 1 to 253 characters of a-z, 0-9, '.' and '-'. */
export function isRpId(text) {
  return typeof text === 'string' && text.length > 0 && text.length <= 253 && /^[a-z0-9.-]+$/.test(text);
}

function isNonce(text) {
  return typeof text === 'string' && text.length >= 16 && text.length <= 128 && BASE64URL.test(text);
}

// A decimal in its one spelling, within a signed 64-bit value, as wholeNumber gives it; or null.
function decimal(text) {
  if (text.length === 0 || text.length > 19 || (text.length > 1 && text[0] === '0') || !/^[0-9]+$/.test(text)) return null;
  const value = BigInt(text);
  return value > LONG_MAX ? null : wholeNumber(value);
}

function isWhole(value) {
  if (typeof value === 'bigint') return value >= 0n && value <= LONG_MAX;
  return Number.isSafeInteger(value) && value >= 0;
}

/** Whether text is only Unicode White_Space (or empty), as C#'s string.IsNullOrWhiteSpace says. */
export function isBlank(text) {
  return Array.from(text).every((character) => WHITE_SPACE.has(character.codePointAt(0)));
}

function strictUtf8(bytes) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

async function sha256Hex(bytes) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

function same(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
