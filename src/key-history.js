// Key history documents (bam.protocol's spec/key-history.md): what a key repository serves at GET {base}keys/{accountId}.
// A document carries the chain's raw envelopes and a projection of every key's status. A reader re-verifies the
// envelopes and refuses a document whose projection disagrees with them. This mirrors bam.protocol's C#
// KeyHistoryDocumentCodec, KeyHistoryProjection and RepositoryLevel.
import { ACCOUNT_KEY_MAXIMUM_ENTRIES, ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES, LEVELS, envelopeHash, isHex64, isRpId, wholeNumber } from './account-key-chain.js';
import { b64Decode, b64Encode, utf8 } from './encoding.js';

/** How deep a document's JSON may nest: objects and arrays, the document itself included. */
export const MAXIMUM_DOCUMENT_DEPTH = 8;

const DOCUMENT_FIELDS = ['level', 'accountId', 'headSeq', 'headHash', 'envelopes', 'keys'];
const LINE_FIELDS = ['fingerprint', 'role', 'name', 'protection', 'addedSeq', 'removal'];
const REMOVAL_FIELDS = ['reason', 'removedSeq', 'compromisedSince'];
const ROLES = ['device', 'request'];
const PROTECTIONS = ['software', 'hardware', 'strongbox'];
const REASONS = ['retired', 'compromised'];
// The longest base64 text of one envelope.
const MAXIMUM_ENVELOPE_TEXT = Math.floor((ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES + 2) / 3) * 4;
const LONG_MAX = 2n ** 63n - 1n;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const ESCAPES = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

/**
 * Reads a document from its UTF-8 bytes. It never throws for bad input: it returns { document } or
 * { error }. The document is { level, accountId, headSeq, headHash, envelopes, keys }, envelopes as Uint8Arrays and
 * each key line { fingerprint, role, name, protection, addedSeq, removal }, removal null or
 * { reason, removedSeq, compromisedSince }.
 *
 * Every field is required; a field it doesn't know is ignored, and a known field written twice is refused. Text that
 * isn't valid (invalid UTF-8, or an escape that leaves a lone surrogate) is refused anywhere in the document. It checks
 * nothing a verifier checks: a document that reads is not yet a document to trust.
 */
export function decodeKeyHistory(bytes, maximumEntries = ACCOUNT_KEY_MAXIMUM_ENTRIES) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('A document is the Uint8Array of its UTF-8 bytes.');
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { error: "The document has a string that isn't valid text." };
  }
  let root;
  try {
    root = parseJson(text);
  } catch (error) {
    return { error: error instanceof JsonError ? error.message : "The document isn't JSON." };
  }
  const problem = readDocument(root, maximumEntries);
  return typeof problem === 'string' ? { error: problem } : { document: problem };
}

/** Writes a document as UTF-8 JSON, with the field names and spellings a reader reads. */
export function encodeKeyHistory(document) {
  const string = (value) => JSON.stringify(String(value));
  const number = (value) => String(wholeNumber(value));
  const removal = (value) => (value === null
    ? 'null'
    : `{"reason":${string(value.reason)},"removedSeq":${number(value.removedSeq)},"compromisedSince":${value.compromisedSince === null ? 'null' : number(value.compromisedSince)}}`);
  const line = (key) => `{"fingerprint":${string(key.fingerprint)},"role":${string(key.role)},"name":${string(key.name)},` +
    `"protection":${string(key.protection)},"addedSeq":${number(key.addedSeq)},"removal":${removal(key.removal)}}`;
  return utf8(`{"level":${string(document.level)},"accountId":${string(document.accountId)},"headSeq":${number(document.headSeq)},` +
    `"headHash":${string(document.headHash)},"envelopes":[${document.envelopes.map((envelope) => string(b64Encode(envelope))).join(',')}],` +
    `"keys":[${document.keys.map(line).join(',')}]}`);
}

/**
 * The document a verified chain projects to: its envelopes and state as {@link verifyAccountKeyChain} gave them. The
 * keys come in the order the chain listed them, by the seq of the entry, each device key before its request key.
 * Rejects when the state isn't this chain's (its head differs).
 */
export async function projectKeyHistory(envelopes, state) {
  if (envelopes.length !== state.headSeq + 1 || (await envelopeHash(envelopes.at(-1))) !== state.headHash) {
    throw new Error("The state isn't the state of this chain: its head differs.");
  }
  const keys = [];
  for (let seq = 0; seq <= state.headSeq; seq++) {
    const device = state.deviceListedAt(seq);
    if (!device) continue;
    for (const fingerprint of [device.deviceFingerprint, device.requestFingerprint]) {
      const status = state.keyStatusAt(fingerprint);
      const removal = status.kind === 'removed'
        ? { reason: status.reason, removedSeq: status.removedSeq, compromisedSince: status.compromisedSince }
        : null;
      keys.push({ fingerprint, role: status.role, name: device.name, protection: device.protection, addedSeq: seq, removal });
    }
  }
  return { level: state.level, accountId: state.accountId, headSeq: state.headSeq, headHash: state.headHash, envelopes: [...envelopes], keys };
}

/**
 * Whether a document says what its own envelopes verify to: the same level, account, head and key lines as the
 * projection of those envelopes. The envelopes aren't compared, since the projection is made from them.
 */
export function keyHistoryAgrees(claimed, projected) {
  return claimed.level === projected.level
    && claimed.accountId === projected.accountId
    && claimed.headSeq === projected.headSeq
    && claimed.headHash === projected.headHash
    && claimed.keys.length === projected.keys.length
    && claimed.keys.every((line, index) => sameLine(line, projected.keys[index]));
}

function sameLine(a, b) {
  if (a.fingerprint !== b.fingerprint || a.role !== b.role || a.name !== b.name || a.protection !== b.protection || a.addedSeq !== b.addedSeq) return false;
  if (a.removal === null || b.removal === null) return a.removal === b.removal;
  return a.removal.reason === b.removal.reason && a.removal.removedSeq === b.removal.removedSeq && a.removal.compromisedSince === b.removal.compromisedSince;
}

/**
 * Which key repository a reader trusts for a level, and whose receipts count there. There is no default level.
 * `baseUri` ends in '/'; documents are at keys/{accountId} under it. It is HTTPS, or HTTP to a loopback host.
 */
export class RepositoryLevel {
  constructor({ level, baseUri, trustedReceiptDomains = [] }) {
    this.level = level;
    this.baseUri = baseUri;
    this.trustedReceiptDomains = trustedReceiptDomains;
    Object.freeze(this);
  }

  /** Why this level can't be used, or null when it can. */
  problem() {
    if (!LEVELS.includes(this.level)) return 'level must be dev, test or prod.';
    let url;
    try {
      url = new URL(String(this.baseUri));
    } catch {
      return 'baseUri must be an absolute address.';
    }
    if (!(url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(url.hostname)))) return 'baseUri must be HTTPS, or HTTP to a loopback host.';
    if (!url.pathname.endsWith('/') || url.href.includes('?') || url.href.includes('#') || url.username || url.password) {
      return 'baseUri must end in / and carry no query, fragment or user info.';
    }
    if (!Array.isArray(this.trustedReceiptDomains) || !this.trustedReceiptDomains.every(isRpId)) {
      return 'trustedReceiptDomains must be a list of lowercase domain names.';
    }
    return null;
  }

  /** The address of an account's document. Throws a TypeError for an account id that isn't 64 lowercase hex digits. */
  documentUri(accountId) {
    if (!isHex64(accountId)) throw new TypeError('An account id is 64 lowercase hex digits.');
    return new URL('keys/' + accountId, String(this.baseUri)).href;
  }
}

function isLoopback(hostname) {
  return hostname === 'localhost' || hostname === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(hostname);
}

// ---------------------------------------------------------------------------------------------------------------
// Reading

// The document, or why it didn't read.
function readDocument(root, maximumEntries) {
  const fields = known(root, DOCUMENT_FIELDS, 'The document');
  if (typeof fields === 'string') return fields;
  const level = stringOf(fields.level);
  if (!LEVELS.includes(level)) return 'level is not dev, test or prod.';
  if (!isHex64(stringOf(fields.accountId)) || !isHex64(stringOf(fields.headHash))) return 'accountId and headHash must be 64 lowercase hex characters.';
  const headSeq = seqOf(fields.headSeq);
  if (headSeq === null) return 'headSeq must be a non-negative integer.';
  if (fields.envelopes.kind !== 'array') return 'envelopes must be an array.';
  const items = fields.envelopes.items;
  if (items.length === 0 || items.length > maximumEntries) return `envelopes must hold 1 to ${maximumEntries} entries.`;
  const envelopes = [];
  for (const item of items) {
    if (item.kind !== 'string' || item.value.length > MAXIMUM_ENVELOPE_TEXT) {
      return `Each envelope must be a base64 string of at most ${ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES} bytes.`;
    }
    if (!/^[A-Za-z0-9+/=]*$/.test(item.value)) return 'Each envelope must be standard base64, with no spaces or line breaks.';
    let bytes;
    try {
      bytes = b64Decode(item.value);
    } catch {
      return 'Each envelope must be standard base64.';
    }
    if (bytes.length === 0 || bytes.length > ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES) return `Each envelope must be 1 to ${ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES} bytes.`;
    envelopes.push(bytes);
  }
  if (fields.keys.kind !== 'array' || fields.keys.items.length > 2 * maximumEntries) return `keys must be an array of at most ${2 * maximumEntries} lines.`;
  const keys = [];
  for (const item of fields.keys.items) {
    const line = readLine(item);
    if (typeof line === 'string') return line;
    keys.push(line);
  }
  return { level, accountId: fields.accountId.value, headSeq, headHash: fields.headHash.value, envelopes, keys };
}

function readLine(item) {
  const fields = known(item, LINE_FIELDS, 'A key line');
  if (typeof fields === 'string') return fields;
  if (!isHex64(stringOf(fields.fingerprint))) return 'fingerprint must be 64 lowercase hex characters.';
  const role = stringOf(fields.role);
  if (!ROLES.includes(role)) return 'role is not device or request.';
  if (fields.name.kind !== 'string') return 'name must be a string.';
  const protection = stringOf(fields.protection);
  if (!PROTECTIONS.includes(protection)) return 'protection is not software, hardware or strongbox.';
  const addedSeq = seqOf(fields.addedSeq);
  if (addedSeq === null) return 'addedSeq must be a non-negative integer.';
  let removal = null;
  if (fields.removal.kind !== 'null') {
    removal = readRemoval(fields.removal);
    if (typeof removal === 'string') return removal;
  }
  return { fingerprint: fields.fingerprint.value, role, name: fields.name.value, protection, addedSeq, removal };
}

function readRemoval(item) {
  const fields = known(item, REMOVAL_FIELDS, 'A removal');
  if (typeof fields === 'string') return fields;
  const reason = stringOf(fields.reason);
  if (!REASONS.includes(reason)) return 'reason is not retired or compromised.';
  const removedSeq = seqOf(fields.removedSeq);
  if (removedSeq === null) return 'removedSeq must be a non-negative integer.';
  let compromisedSince = null;
  if (fields.compromisedSince.kind !== 'null') {
    compromisedSince = seqOf(fields.compromisedSince);
    if (compromisedSince === null) return 'compromisedSince must be null or a non-negative integer.';
  }
  if ((reason === 'compromised') !== (compromisedSince !== null)) return 'A compromised removal has a compromisedSince time, and a retired one has none.';
  return { reason, removedSeq, compromisedSince };
}

// An object's known fields by name, or why not: not an object, a known field written twice, or one missing.
function known(value, names, what) {
  if (value.kind !== 'object') return what + ' must be a JSON object.';
  const fields = {};
  for (const [name, member] of value.members) {
    if (!names.includes(name)) continue;
    if (Object.hasOwn(fields, name)) return `${what} has ${name} twice.`;
    fields[name] = member;
  }
  const missing = names.find((name) => !Object.hasOwn(fields, name));
  return missing ? `${what} has no ${missing}.` : fields;
}

function stringOf(value) {
  return value.kind === 'string' ? value.value : null;
}

// A JSON integer from 0 to 2^63 - 1, written with no fraction or exponent ("-0" reads as 0, as in C#), or null.
function seqOf(value) {
  if (value.kind !== 'number' || !/^-?(0|[1-9][0-9]*)$/.test(value.text)) return null;
  const big = BigInt(value.text);
  return big < 0n || big > LONG_MAX ? null : wholeNumber(big);
}

class JsonError extends Error {}

// A strict JSON reader (RFC 8259): no comments, no trailing commas, no byte order mark, at most MAXIMUM_DOCUMENT_DEPTH
// levels. It keeps every member of an object, so a field written twice can be seen, and keeps numbers as their text.
// JSON.parse does neither, and accepts an escape that leaves a lone surrogate.
function parseJson(text) {
  let at = 0;
  const notJson = () => new JsonError("The document isn't JSON.");
  const space = () => {
    while (at < text.length) {
      const c = text.charCodeAt(at);
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) break;
      at++;
    }
  };
  const readString = () => {
    at++;
    let out = '';
    let run = at;
    for (;;) {
      if (at >= text.length) throw notJson();
      const c = text.charCodeAt(at);
      if (c === 0x22) {
        out += text.slice(run, at);
        at++;
        break;
      }
      if (c < 0x20) throw notJson();
      if (c !== 0x5c) {
        at++;
        continue;
      }
      out += text.slice(run, at);
      const escape = text[at + 1];
      if (escape === 'u') {
        const hex = text.slice(at + 2, at + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw notJson();
        out += String.fromCharCode(parseInt(hex, 16));
        at += 6;
      } else if (Object.hasOwn(ESCAPES, escape)) {
        out += ESCAPES[escape];
        at += 2;
      } else {
        throw notJson();
      }
      run = at;
    }
    if (LONE_SURROGATE.test(out)) throw new JsonError("The document has a string that isn't valid text.");
    return out;
  };
  const readValue = (depth) => {
    space();
    const c = text[at];
    if (c === '{' || c === '[') {
      if (depth >= MAXIMUM_DOCUMENT_DEPTH) throw new JsonError(`The document nests deeper than ${MAXIMUM_DOCUMENT_DEPTH} levels.`);
      const close = c === '{' ? '}' : ']';
      const entries = [];
      at++;
      space();
      if (text[at] === close) {
        at++;
      } else {
        for (;;) {
          if (c === '{') {
            space();
            if (text[at] !== '"') throw notJson();
            const name = readString();
            space();
            if (text[at] !== ':') throw notJson();
            at++;
            entries.push([name, readValue(depth + 1)]);
          } else {
            entries.push(readValue(depth + 1));
          }
          space();
          if (text[at] === ',') {
            at++;
          } else if (text[at] === close) {
            at++;
            break;
          } else {
            throw notJson();
          }
        }
      }
      return c === '{' ? { kind: 'object', members: entries } : { kind: 'array', items: entries };
    }
    if (c === '"') return { kind: 'string', value: readString() };
    for (const [word, kind] of [['true', 'true'], ['false', 'false'], ['null', 'null']]) {
      if (text.startsWith(word, at)) {
        at += word.length;
        return { kind };
      }
    }
    NUMBER.lastIndex = at;
    const match = NUMBER.exec(text);
    if (!match) throw notJson();
    at += match[0].length;
    return { kind: 'number', text: match[0] };
  };
  const root = readValue(0);
  space();
  if (at !== text.length) throw notJson();
  return root;
}
