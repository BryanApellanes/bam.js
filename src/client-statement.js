// BAM-CLIENT-STATEMENT-1: the statement a host signs over each service description or client file it serves.
//
// See "Signing" in the generated service clients design (threeheadz-tracker#63) and bam.protocol#237. The statement
// is UTF-8, eight lines joined by \n with no trailing newline:
//
//     BAM-CLIENT-STATEMENT-1
//     <audience>            the host's canonical origin
//     <service>             the catalog name
//     <language>            json, js, py or cs
//     <list>                whose list the body is: a BamAccess name, or all
//     <body sha-256>        lower-case hex of the bytes served
//     <description sha-256> lower-case hex of the description the body was made from (the body hash for json)
//     <signed at>           Unix seconds, plain decimal
//
// The Bam-Client-Statement header is base64url(statement) "." base64url(DER signature), base64url without padding.
// The signature is ECDSA P-256 with SHA-256 by the host key, which the client's operator pinned by fingerprint.
import { canonicalOrigin } from './canonical.js';
import { b64urlDecode, bodyBytes, strictB64urlDecode, toHex } from './encoding.js';
import { canonicalSpki, fingerprintOf, verify } from './keys.js';

export const CLIENT_STATEMENT_TAG = 'BAM-CLIENT-STATEMENT-1';
export const CLIENT_STATEMENT_HEADER = 'Bam-Client-Statement';
/** A statement signed more than this many seconds ahead of the local clock is refused (check 5). Inclusive. */
export const FUTURE_LIMIT_SECONDS = 300;

const LINES = 8;
const FINGERPRINT = /^[0-9a-f]{64}$/;
const HASH = /^[0-9a-f]{64}$/;
const SIGNED_AT = /^(0|[1-9][0-9]*)$/;
// The token only verifyClientStatement holds, so only it can mint a VerifiedClientStatement.
const MINT = Symbol('mint');

/**
 * A statement the client refuses. reason names the check that refused it:
 * missing-statement, malformed, signature, version, audience, service, language, list, body-hash,
 * description-hash, future or older. The names are this library's, not values on the wire.
 */
export class ClientStatementRefusal extends Error {
  constructor(reason, message) {
    super(message);
    this.name = 'ClientStatementRefusal';
    this.reason = reason;
  }
}

const key = (...parts) => JSON.stringify(parts);

/**
 * What a client remembers about the statements it has accepted: for each audience, service, language and list, the
 * newest signing time and the body it signed (check 6), and for each audience, service and language, the last list it
 * accepted (so a change of list is reported).
 *
 * It lives in memory only. In a page, the shared pageStatementMemory lasts until the page is reloaded or closed, and
 * forget() clears it sooner. A new page, or forget(), starts with nothing remembered, so check 6 then accepts any
 * validly signed statement: see "What rule 6 covers" in the design.
 */
export class ClientStatementMemory {
  #times = new Map();
  #lists = new Map();

  /** The newest accepted { signedAt, bodyHash } for this list, or null. */
  recall(audience, service, language, list) {
    return this.#times.get(key(audience, service, language, list)) ?? null;
  }

  /** The list last accepted for this audience, service and language, or null. */
  lastList(audience, service, language) {
    return this.#lists.get(key(audience, service, language)) ?? null;
  }

  /** Records an accepted statement. The remembered time never moves back. */
  remember(audience, service, language, list, signedAt, bodyHash) {
    const times = key(audience, service, language, list);
    const known = this.#times.get(times);
    if (known === undefined || signedAt >= known.signedAt) this.#times.set(times, Object.freeze({ signedAt, bodyHash }));
    this.#lists.set(key(audience, service, language), list);
  }

  /** Forgets everything. */
  forget() {
    this.#times.clear();
    this.#lists.clear();
  }
}

/** The memory verifyClientStatement uses when it is given none: one per page or process. */
export const pageStatementMemory = new ClientStatementMemory();

const minted = new WeakSet();

/**
 * A statement that passed every check, with the bytes it covers. Only verifyClientStatement makes one, and
 * isVerifiedClientStatement tells a real one from an object that only looks like one.
 */
export class VerifiedClientStatement {
  #body;

  constructor(token, fields, body) {
    if (token !== MINT) throw new TypeError('A VerifiedClientStatement comes from verifyClientStatement only.');
    Object.assign(this, fields);
    this.#body = body;
    Object.freeze(this);
    minted.add(this);
  }

  /** A copy of the bytes the statement covers, exactly as they were received. */
  get body() {
    return this.#body.slice();
  }
}

/** Whether value is a statement verifyClientStatement accepted (not a look-alike). */
export function isVerifiedClientStatement(value) {
  return minted.has(value);
}

/**
 * Reads the keys a host publishes at GET /actor/server-key ({current, next?}, each {publicKey: base64url SPKI}).
 * Returns their SubjectPublicKeyInfo bytes. The fingerprints the answer states are not trusted; a key is used for a
 * statement only when its own fingerprint is pinned.
 */
export function readHostKeys(document) {
  const keys = [];
  for (const name of ['current', 'next']) {
    const entry = document?.[name];
    if (entry === undefined || entry === null) continue;
    let spki;
    try {
      if (typeof entry.publicKey !== 'string') throw new Error(`The host's ${name} key has no publicKey.`);
      spki = canonicalSpki(b64urlDecode(entry.publicKey));
    } catch (error) {
      // The next key is only offered ahead of a rotation; one that can't be read doesn't stop the current key being
      // used, just as pinnedKeys skips a key it can't read. The current key must be readable.
      if (name === 'next') continue;
      throw error;
    }
    keys.push(spki);
  }
  if (keys.length === 0) throw new Error('The host published no key.');
  return keys;
}

async function sha256Hex(bytes) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

/** The pinned keys among those offered: each key's fingerprint, computed here, must be in pins. */
async function pinnedKeys(hostKeys, pins) {
  const wanted = new Set(pins);
  const keys = [];
  for (const offered of hostKeys) {
    let spki;
    try {
      spki = canonicalSpki(offered);
    } catch {
      continue;
    }
    if (wanted.has(await fingerprintOf(spki))) keys.push(spki);
  }
  return keys;
}

function received(body) {
  if (typeof body === 'string' || body === undefined || body === null) {
    // A string has already been decoded, and its bytes may not be the ones the host signed.
    throw new TypeError('The body is the bytes received (a Uint8Array or an ArrayBuffer), not text.');
  }
  // A copy into a plain Uint8Array: a Node Buffer's slice() is a view of the caller's memory, not a copy, and the
  // caller could change the bytes after they were checked.
  return new Uint8Array(bodyBytes(body));
}

/**
 * Checks a Bam-Client-Statement header against the body it came with, and returns a VerifiedClientStatement. Throws
 * ClientStatementRefusal when any check fails. The checks, from the design:
 *
 * 1. The signature verifies with a pinned key: one of hostKeys whose fingerprint is in pins.
 * 2. The audience equals the origin the client was configured with.
 * 3. The service and language equal what was asked for. When expectedList is given, a different list is refused;
 *    otherwise the list is reported in the result, and so is a change from the list last accepted for the same
 *    audience, service and language (listChange: {from, to}). A change is never refused; check 6 starts fresh for a
 *    list not seen before.
 * 4. The body hash equals the SHA-256 of the bytes received (and, for json, the description hash equals it too).
 * 5. The signing time is no more than FUTURE_LIMIT_SECONDS ahead of clock(). Such a statement is never remembered.
 * 6. The signing time is not older than the newest statement accepted for the same audience, service, language and
 *    list, unless it signs the same body. An equal time is accepted. A statement refused for any reason is never
 *    remembered.
 *
 * body is the bytes received, never re-serialized. hostKeys are SubjectPublicKeyInfo bytes or PEM text (readHostKeys
 * reads them from /actor/server-key); pins are the fingerprints the operator gave. Nothing is pinned on first use.
 * memory defaults to pageStatementMemory.
 */
export async function verifyClientStatement({
  header, body, hostKeys, pins, audience, service, language, expectedList = null,
  clock = () => Date.now() / 1000, memory = pageStatementMemory,
} = {}) {
  const bytes = received(body);
  if (!Array.isArray(pins) || pins.length === 0 || pins.some((pin) => typeof pin !== 'string' || !FINGERPRINT.test(pin.toLowerCase()))) {
    throw new TypeError('pins are the host key fingerprints the operator gave: at least one, each 64 hex digits.');
  }
  if (!Array.isArray(hostKeys)) throw new TypeError('hostKeys are the host\'s public keys (see readHostKeys).');
  if (typeof service !== 'string' || !service || typeof language !== 'string' || !language) {
    throw new TypeError('service and language are what the client asked for.');
  }
  if (expectedList !== null && (typeof expectedList !== 'string' || !expectedList)) {
    throw new TypeError('expectedList is the name of a list, or null.');
  }
  const configured = canonicalOrigin(audience);

  if (header === undefined || header === null || header === '') {
    throw new ClientStatementRefusal('missing-statement', `The answer has no ${CLIENT_STATEMENT_HEADER} header.`);
  }
  const parts = typeof header === 'string' ? header.split('.') : [];
  const statementBytes = parts.length === 2 ? strictB64urlDecode(parts[0]) : null;
  const signature = parts.length === 2 ? strictB64urlDecode(parts[1]) : null;
  if (statementBytes === null || signature === null) {
    throw new ClientStatementRefusal('malformed', `The ${CLIENT_STATEMENT_HEADER} header is not <statement>.<signature> in base64url.`);
  }

  // Check 1, before anything in the statement is read.
  const keys = await pinnedKeys(hostKeys, pins.map((pin) => pin.toLowerCase()));
  let signed = false;
  for (const spki of keys) {
    if (await verify(spki, statementBytes, signature)) {
      signed = true;
      break;
    }
  }
  if (!signed) {
    throw new ClientStatementRefusal('signature', keys.length === 0
      ? 'None of the host\'s keys is pinned, so the statement cannot be checked.'
      : 'The statement is not signed by a pinned host key.');
  }
  const bodyHash = await sha256Hex(bytes);

  // Nothing is awaited from here on, so what is checked against memory and what is remembered can't be interleaved
  // with another verification.
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(statementBytes);
  } catch {
    throw new ClientStatementRefusal('malformed', 'The statement is not UTF-8.');
  }
  const firstLine = text.split('\n')[0];
  if (firstLine !== CLIENT_STATEMENT_TAG && !firstLine.startsWith(CLIENT_STATEMENT_TAG + '\r')) {
    throw new ClientStatementRefusal('version', `The statement is not ${CLIENT_STATEMENT_TAG}.`);
  }
  const lines = text.split('\n');
  if (text.includes('\r') || lines.length !== LINES || lines.some((line) => line === '')) {
    throw new ClientStatementRefusal('malformed', `The statement is not ${LINES} lines joined by \\n.`);
  }
  const [, signedAudience, signedService, signedLanguage, list, signedBodyHash, descriptionHash, signedAtText] = lines;
  if (!SIGNED_AT.test(signedAtText) || !Number.isSafeInteger(Number(signedAtText))) {
    throw new ClientStatementRefusal('malformed', 'The statement\'s signing time is not plain decimal seconds.');
  }
  const signedAt = Number(signedAtText);

  // Checks 2 and 3.
  if (signedAudience !== configured) {
    throw new ClientStatementRefusal('audience', `The statement is for ${signedAudience}, not ${configured}.`);
  }
  if (signedService !== service) {
    throw new ClientStatementRefusal('service', `The statement is for the service ${signedService}, not ${service}.`);
  }
  if (signedLanguage !== language) {
    throw new ClientStatementRefusal('language', `The statement is for ${signedLanguage}, not ${language}.`);
  }
  if (expectedList !== null && list !== expectedList) {
    throw new ClientStatementRefusal('list', `The statement is for the ${list} list, not the ${expectedList} list asked for.`);
  }

  // Check 4.
  if (signedBodyHash !== bodyHash) {
    throw new ClientStatementRefusal('body-hash', 'The body is not the one the statement signs.');
  }
  if (language === 'json' ? descriptionHash !== bodyHash : !HASH.test(descriptionHash)) {
    throw new ClientStatementRefusal('description-hash', language === 'json'
      ? 'For a description, the description hash is the body hash, and here it is not.'
      : 'The statement\'s description hash is not lower-case SHA-256 hex.');
  }

  // Check 5.
  const now = clock();
  // A clock that gives no time would turn this check off, since every comparison with NaN is false.
  if (typeof now !== 'number' || !Number.isFinite(now)) throw new TypeError('clock() returned no finite time in seconds.');
  if (signedAt > now + FUTURE_LIMIT_SECONDS) {
    throw new ClientStatementRefusal('future',
      `The statement was signed at ${signedAt}, more than ${FUTURE_LIMIT_SECONDS} seconds ahead of this clock (${Math.floor(now)}).`);
  }

  // Check 6.
  const newest = memory.recall(configured, service, language, list);
  if (newest !== null && signedAt < newest.signedAt && bodyHash !== newest.bodyHash) {
    throw new ClientStatementRefusal('older',
      `The statement was signed at ${signedAt}, before the one already accepted for the ${list} list (signed at ${newest.signedAt}), ` +
      'and signs another body.');
  }

  const previous = memory.lastList(configured, service, language);
  memory.remember(configured, service, language, list, signedAt, bodyHash);
  return new VerifiedClientStatement(MINT, {
    audience: configured,
    service,
    language,
    list,
    listChange: previous !== null && previous !== list ? Object.freeze({ from: previous, to: list }) : null,
    signedAt,
    bodyHash,
    descriptionHash,
  }, bytes);
}
