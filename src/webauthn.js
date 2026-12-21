// The WebAuthn pieces a recovery passkey's signature is checked with (bam.protocol's spec/account-key-chain.md,
// "WebAuthn"; bam.protocol#251). This mirrors bam.encryption's ClientData, AuthenticatorData, TaggedPayload.ChallengeFor
// and CoseKey as the C# AccountKeyPasskeyCheck uses them, and bam.protocol's RelyingPartyPolicy. Each reader says what
// is wrong in words; the chain verifier turns that into the spec's refusal code.
import { LEVELS, isBlank, isRpId } from './account-key-chain.js';
import { cborItemEnd, es256Coordinates } from './cose-key.js';
import { b64urlEncode, toHex, utf8 } from './encoding.js';
import { canonicalSpki } from './keys.js';

export const TYPE_GET = 'webauthn.get';
export const TYPE_CREATE = 'webauthn.create';

const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_ATTESTED_CREDENTIAL = 0x40;
const FLAG_EXTENSIONS = 0x80;
const AUTHENTICATOR_HEADER_BYTES = 37;
// System.Text.Json's Utf8JsonReader, which the C# check reads clientDataJSON with, refuses a 65th nested container.
const MAXIMUM_JSON_DEPTH = 64;
// Newtonsoft, which reads it next, refuses an integer literal longer than this, sign included.
const MAXIMUM_INTEGER_CHARACTERS = 380;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const SPKI_PREFIX = Uint8Array.from([0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04]);

/** A recovery passkey's rptag: HMAC-SHA256(salt, RP id), lowercase hex, as its add-recovery carries it. */
export async function rpTag(salt, rpId) {
  const key = await crypto.subtle.importKey('raw', salt, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8(rpId))));
}

/** The WebAuthn challenge that signs a payload: base64url, without padding, of its SHA-256. */
export async function challengeFor(payload) {
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', payload)));
}

/**
 * Reads clientDataJSON in its one form: strict UTF-8, one JSON object, no member repeated in any object, and string
 * type, challenge and origin, with crossOrigin absent, null or a boolean. Returns { clientData } with
 * { type, challenge, origin, crossOrigin }, or { problem } saying why not.
 */
export function readClientData(raw) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    return { problem: 'clientDataJSON is not UTF-8.' };
  }
  let top;
  try {
    if (tooDeep(text)) throw new JsonProblem(false);
    top = parseJson(text);
  } catch (error) {
    if (!(error instanceof JsonProblem)) throw error;
    return { problem: error.repeated ? 'clientDataJSON repeats a member.' : 'clientDataJSON is not valid JSON.' };
  }
  if (top.type !== 'object') return { problem: 'clientDataJSON is not a JSON object.' };
  const values = ['type', 'challenge', 'origin'].map((name) => top.members.get(name));
  if (values.some((value) => value?.type !== 'string' || value.value === '')) {
    return { problem: 'clientDataJSON is missing type, challenge or origin, or one of them is not a string.' };
  }
  const crossOrigin = top.members.get('crossOrigin');
  if (crossOrigin !== undefined && crossOrigin.type !== 'null' && crossOrigin.type !== 'boolean') {
    return { problem: 'clientDataJSON crossOrigin is not a boolean.' };
  }
  return {
    clientData: Object.freeze({
      type: values[0].value, challenge: values[1].value, origin: values[2].value, crossOrigin: crossOrigin?.value === true,
    }),
  };
}

/**
 * Reads an assertion's authenticatorData: the 37-byte header, no attested credential, and an extension block, when the
 * ED flag says there is one, that is one well-formed CBOR item running to the end. Returns { authenticatorData } with
 * { rpIdHash, flags, signCount, userPresent, userVerified, extensionsAreAMap }, or { problem }. Whether the extensions
 * are a map is left to the caller, in its order.
 */
export function readAssertionAuthenticatorData(raw) {
  const data = raw instanceof Uint8Array ? raw : new Uint8Array(0);
  if (data.length < AUTHENTICATOR_HEADER_BYTES) return { problem: 'authenticatorData is shorter than 37 bytes.' };
  const flags = data[32];
  if (flags & FLAG_ATTESTED_CREDENTIAL) return { problem: "An assertion's authenticatorData has no attested credential." };
  let position = AUTHENTICATOR_HEADER_BYTES;
  if (flags & FLAG_EXTENSIONS) {
    try {
      position = cborItemEnd(data, position);
    } catch {
      return { problem: 'authenticatorData extensions are not valid CBOR.' };
    }
  }
  if (position !== data.length) return { problem: `authenticatorData has ${data.length - position} trailing bytes.` };
  return {
    authenticatorData: Object.freeze({
      rpIdHash: data.slice(0, 32),
      flags,
      signCount: new DataView(data.buffer, data.byteOffset + 33, 4).getUint32(0),
      userPresent: Boolean(flags & FLAG_USER_PRESENT),
      userVerified: Boolean(flags & FLAG_USER_VERIFIED),
      extensionsAreAMap: !(flags & FLAG_EXTENSIONS) || data[AUTHENTICATOR_HEADER_BYTES] >> 5 === 5,
    }),
  };
}

/**
 * The canonical SubjectPublicKeyInfo of a COSE_Key a recovery passkey may sign with (EC2, ES256, P-256, a point on the
 * curve), or null.
 */
export function recoveryPublicKey(coseKey) {
  const coordinates = es256Coordinates(coseKey);
  if (!coordinates) return null;
  const spki = new Uint8Array(SPKI_PREFIX.length + 64);
  spki.set(SPKI_PREFIX, 0);
  spki.set(coordinates.x, SPKI_PREFIX.length);
  spki.set(coordinates.y, SPKI_PREFIX.length + 32);
  try {
    return canonicalSpki(spki);
  } catch {
    return null;
  }
}

/** Whether an add-recovery may list this COSE_Key: ES256 on P-256, so the passkey can sign later. */
export function isSupportedRecoveryKey(coseKey) {
  return recoveryPublicKey(coseKey) !== null;
}

const MADE_HERE = Symbol('relying party policy');

/**
 * The relying parties of a level: which RP ids a recovery passkey may be for, and from which origins.
 *
 * {@link RelyingPartyPolicy.NONE} allows none, so every passkey-signed entry is refused as RpIdNotAllowed. Make one for
 * a level with {@link RelyingPartyPolicy.forLevel}; nothing else makes one, as nothing else does in C#, so a policy
 * without a level always allows nothing and can't carry RP ids past the verifier's level check.
 */
export class RelyingPartyPolicy {
  #level;
  #origins;

  constructor(token, level, origins) {
    if (token !== MADE_HERE) throw new TypeError('Make a policy with RelyingPartyPolicy.forLevel, or use RelyingPartyPolicy.NONE.');
    this.#level = level;
    this.#origins = origins;
    Object.freeze(this);
  }

  /** The policy that allows no relying party. */
  static get NONE() {
    return NONE;
  }

  /**
   * A policy for a level: `entries` is an iterable of { rpId, origins }, each RP id a lowercase DNS name with at least
   * one origin and no blank one (origins a list, never a bare string), and no RP id twice. Throws RangeError for
   * anything out of form.
   */
  static forLevel(level, entries) {
    if (!LEVELS.includes(level)) throw new RangeError('The level must be dev, test or prod.');
    const origins = new Map();
    for (const entry of entries ?? []) {
      if (!isRpId(entry?.rpId)) throw new RangeError('Every RP id must be a lowercase DNS name.');
      const given = entry.origins;
      if (typeof given === 'string' || typeof given?.[Symbol.iterator] !== 'function') {
        throw new RangeError(`${entry.rpId}'s origins must be a list of origins, never one string.`);
      }
      const listed = Array.from(given);
      if (listed.length === 0 || listed.some((origin) => typeof origin !== 'string' || isBlank(origin))) {
        throw new RangeError(`${entry.rpId} must have at least one origin, and no blank one.`);
      }
      if (origins.has(entry.rpId)) throw new RangeError(`${entry.rpId} appears twice.`);
      origins.set(entry.rpId, new Set(listed));
    }
    return new RelyingPartyPolicy(MADE_HERE, level, origins);
  }

  /** The level the policy is for, or null for NONE. */
  get level() {
    return this.#level;
  }

  allowsRpId(rpId) {
    return typeof rpId === 'string' && this.#origins.has(rpId);
  }

  allowsOrigin(rpId, origin) {
    return typeof rpId === 'string' && typeof origin === 'string' && Boolean(this.#origins.get(rpId)?.has(origin));
  }
}

const NONE = new RelyingPartyPolicy(MADE_HERE, null, new Map());

// ---------------------------------------------------------------------------------------------------------------
// JSON in its one form

class JsonProblem extends Error {
  constructor(repeated) {
    super(repeated ? 'A member is repeated.' : 'Not valid JSON.');
    this.repeated = repeated;
  }
}

// More than 64 nested containers, counted outside strings, as bam.py counts them before parsing.
function tooDeep(text) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (const character of text) {
    if (inString) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === '"') inString = false;
    } else if (character === '"') {
      inString = true;
    } else if (character === '[' || character === '{') {
      if (++depth > MAXIMUM_JSON_DEPTH) return true;
    } else if (character === ']' || character === '}') {
      depth--;
    }
  }
  return false;
}

const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/y;
const ESCAPES = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

// RFC 8259 JSON, read the way bam.py reads it: one value, objects as Maps that refuse a repeated member or a member
// name holding a lone surrogate, integers kept as their text and refused past 380 characters, never NaN or Infinity.
function parseJson(text) {
  let position = 0;
  const fail = () => {
    throw new JsonProblem(false);
  };
  const space = () => {
    while (position < text.length && ' \t\n\r'.includes(text[position])) position++;
  };
  const string = () => {
    position++;
    let value = '';
    for (;;) {
      if (position >= text.length) fail();
      const character = text[position++];
      if (character === '"') return value;
      if (character.charCodeAt(0) < 0x20) fail();
      if (character !== '\\') {
        value += character;
        continue;
      }
      const escape = text[position++];
      if (escape === 'u') {
        const hex = text.slice(position, position + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail();
        value += String.fromCharCode(parseInt(hex, 16));
        position += 4;
      } else if (Object.hasOwn(ESCAPES, escape ?? '')) {
        value += ESCAPES[escape];
      } else {
        fail();
      }
    }
  };
  const value = () => {
    space();
    const character = text[position];
    if (character === '{') {
      position++;
      const members = new Map();
      space();
      if (text[position] === '}') {
        position++;
        return { type: 'object', members };
      }
      for (;;) {
        space();
        if (text[position] !== '"') fail();
        const name = string();
        if (members.has(name)) throw new JsonProblem(true);
        if (LONE_SURROGATE.test(name)) fail();
        space();
        if (text[position++] !== ':') fail();
        members.set(name, value());
        space();
        const next = text[position++];
        if (next === '}') return { type: 'object', members };
        if (next !== ',') fail();
      }
    }
    if (character === '[') {
      position++;
      const items = [];
      space();
      if (text[position] === ']') {
        position++;
        return { type: 'array', items };
      }
      for (;;) {
        items.push(value());
        space();
        const next = text[position++];
        if (next === ']') return { type: 'array', items };
        if (next !== ',') fail();
      }
    }
    if (character === '"') return { type: 'string', value: string() };
    for (const [word, literal] of [['true', { type: 'boolean', value: true }], ['false', { type: 'boolean', value: false }], ['null', { type: 'null' }]]) {
      if (text.startsWith(word, position)) {
        position += word.length;
        return literal;
      }
    }
    NUMBER.lastIndex = position;
    const match = NUMBER.exec(text);
    if (!match) fail();
    position += match[0].length;
    const integer = match[1] === undefined && match[2] === undefined;
    if (integer && match[0].length > MAXIMUM_INTEGER_CHARACTERS) fail();
    return { type: 'number', literal: match[0], integer };
  };
  const top = value();
  space();
  if (position !== text.length) fail();
  return top;
}
