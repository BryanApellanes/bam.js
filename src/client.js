// The actor client: register, get and renew a token, and send signed requests.
import { bodyBytes, utf8 } from './encoding.js';
import { ProofSigner } from './proof.js';
import { clientToken, decodeToken } from './token.js';
import { FetchTransport, IncompleteAnswerError } from './transport.js';

const JSON_TYPE = 'application/json';
// Renew this long before the server token expires, so a request in flight is not caught by the expiry.
const RENEW_MARGIN_SECONDS = 60;
// Headers the client writes itself. A caller's header of the same name, in any case, is dropped.
const OWN_HEADERS = ['authorization', 'x-bam-body-signature', 'x-bam-body-signature-algorithm', 'x-bam-timestamp',
  'x-bam-proof-nonce'];

/**
 * A request the host refused, or an answer the client could not read.
 *
 * status is the HTTP status; retryAfter is in seconds when the host gave one. mayHaveRun is true when the host
 * answered 200, so the operation may have run although its answer could not be used, including a body that was
 * cut off or stalled (cause is then the original error); such a call is never tried again by the client.
 *
 * mayHaveRun false, or an error that isn't a BamError, is not a promise that the operation didn't run. A failure
 * before any status arrives (a network error or a timeout) is whatever fetch throws, and the operation may have run
 * then too. A 502 or 504 from a proxy is a BamError with mayHaveRun false, although the host may have run it.
 */
export class BamError extends Error {
  constructor(status, detail, retryAfter = null, { mayHaveRun = false, cause } = {}) {
    super(`${status}: ${detail}`, cause === undefined ? undefined : { cause });
    this.name = 'BamError';
    this.status = status;
    this.detail = detail;
    this.retryAfter = retryAfter;
    this.mayHaveRun = mayHaveRun;
  }
}

/** Reads a property without regard to the case of its name. A host can change how it writes names. */
function field(document, name) {
  if (document !== null && typeof document === 'object' && !Array.isArray(document)) {
    for (const [key, value] of Object.entries(document)) {
      if (key.toLowerCase() === name.toLowerCase()) return value;
    }
  }
  return undefined;
}

/** The error for a refusal. Never throws: a refusal's body may be JSON, text, or nothing. */
export function refusalOf(response) {
  const text = new TextDecoder('utf-8').decode(response.body).trim();
  let detail = text;
  let document = null;
  try {
    document = JSON.parse(text);
  } catch {
    document = null;
  }
  const stated = field(document, 'detail');
  const messages = field(document, 'messages');
  if (typeof stated === 'string' && stated) {
    detail = stated;
  } else if (Array.isArray(messages) && messages.some((message) => typeof message === 'string')) {
    detail = messages.filter((message) => typeof message === 'string').join(' ');
  }
  const retryAfter = response.header('Retry-After');
  const seconds = typeof retryAfter === 'string' && /^[0-9]+$/.test(retryAfter) ? Number(retryAfter) : null;
  return new BamError(response.status, detail || 'The host gave no reason.', seconds);
}

/**
 * The JSON in a 200 answer, or BamError when it is not JSON. mayHaveRun is for an answer to an operation, which the
 * host may have run although its answer, such as one cut short, can't be read.
 */
function readJson(response, what, { mayHaveRun = false } = {}) {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(response.body));
  } catch {
    const ran = mayHaveRun ? ' The operation may have run; it was not tried again.' : '';
    throw new BamError(response.status, `The host's answer to ${what} was not JSON.${ran}`, null, { mayHaveRun });
  }
}

/**
 * Calls one Bam host as one actor.
 *
 * origin is the host's address, like https://api.example.com, with no path.
 * audience is the value the host's operator gave for client tokens, usually the host's public origin.
 * With serverTokens off, for a host in client-signed-only mode, each request carries a fresh
 * client-signed token and /actor/token is never called.
 * clock returns the time in seconds.
 * proofVersion is the request-proof version to sign: 1 (the default) or 2. Version 2 names the host, so a
 * proof made for one host fails at another; proofAudience is that host's origin as its operator configured
 * it, and defaults to origin. The version never changes because a host asks.
 */
export class ActorClient {
  #origin;
  #keyStore;
  #audience;
  #transport;
  #clock;
  #serverTokens;
  #paths;
  #proofs;
  #token = null;
  #tokenExpires = 0;
  #fetching = null;

  constructor(origin, handle, keyStore, {
    audience,
    transport,
    clock = () => Date.now() / 1000,
    proofClock,
    proofVersion = 1,
    proofAudience,
    serverTokens = true,
    registerPath = '/actor/register',
    tokenPath = '/actor/token',
    invokePath = '/invoke',
  } = {}) {
    this.handle = handle;
    this.#origin = origin;
    this.#keyStore = keyStore;
    this.#audience = audience;
    this.#transport = transport ?? new FetchTransport(origin);
    this.#clock = clock;
    this.#serverTokens = serverTokens;
    this.#paths = { register: registerPath, token: tokenPath, invoke: invokePath };
    if (proofVersion !== 2 && proofAudience !== undefined && proofAudience !== null) {
      // Refused rather than ignored: a caller who set an audience thinks proofs name the host, and with version 1 they don't.
      throw new Error('proofAudience is used only with proofVersion: 2; a version 1 proof names no host.');
    }
    // A version 2 proof names the host: by default the origin this client calls, unless the host's operator
    // configured another (ActorAuth:RequestProofAudience, or the RequestProofAudiences entry for this name).
    this.#proofs = new ProofSigner(keyStore, {
      clock: proofClock ?? clock,
      version: proofVersion,
      audience: proofVersion === 2 ? (proofAudience ?? origin) : undefined,
    });
  }

  /** The host this client calls, as it was given. */
  get origin() {
    return this.#origin;
  }

  /** When the current server token ends, in seconds, or 0 when there is none. */
  get tokenExpires() {
    return this.#tokenExpires;
  }

  /**
   * Registers the actor's public key under its handle and returns the handle.
   *
   * Registering grants nothing by itself: the host's operator admits the handle, and until then every
   * other call is refused with 401. The fingerprint to give the operator is keyStore.fingerprint().
   */
  async register(rsaPublicKeyPem = '') {
    const body = utf8(JSON.stringify({
      KeySetHandle: this.handle,
      PublicRsaKeyPem: rsaPublicKeyPem,
      PublicEccKeyPem: this.#keyStore.publicKeyPem(),
    }));
    const response = await this.#transport.send('POST', this.#paths.register, { 'Content-Type': JSON_TYPE }, body);
    if (response.status !== 200) throw refusalOf(response);
    const handle = field(readJson(response, 'the registration'), 'keySetHandle');
    return typeof handle === 'string' && handle ? handle : this.handle;
  }

  /**
   * The bearer token for the next request, fetched or renewed when needed.
   *
   * With refused, the token is renewed only if the refused one is still the current one, so several
   * requests refused on the same token fetch one new token between them.
   */
  async token({ renew = false, refused } = {}) {
    if (!this.#serverTokens) {
      return clientToken(this.#keyStore, this.handle, { audience: this.#audience, now: this.#clock() });
    }
    // A fetch already under way answers everyone who asks meanwhile.
    if (this.#fetching) return this.#fetching;
    const stale = this.#token === null || this.#clock() >= this.#tokenExpires - RENEW_MARGIN_SECONDS;
    if (stale || (renew && (refused === undefined || refused === this.#token))) {
      this.#fetching = this.#fetchToken().finally(() => {
        this.#fetching = null;
      });
      return this.#fetching;
    }
    return this.#token;
  }

  async #fetchToken() {
    const proof = await clientToken(this.#keyStore, this.handle, { audience: this.#audience, now: this.#clock() });
    const body = utf8(JSON.stringify({ ClientToken: proof }));
    const response = await this.#transport.send('POST', this.#paths.token, { 'Content-Type': JSON_TYPE }, body);
    if (response.status !== 200) throw refusalOf(response);
    const token = field(readJson(response, 'the token request'), 'token');
    if (typeof token !== 'string') throw new BamError(response.status, 'The host answered without a token.');
    // The token's own exp claim says when it ends. It is read here only to know when to renew.
    let expires;
    try {
      expires = decodeToken(token).exp;
    } catch {
      throw new BamError(response.status, 'The host answered with a token that cannot be read.');
    }
    this.#token = token;
    this.#tokenExpires = expires;
    return token;
  }

  /**
   * Sends one request as the actor and returns the host's answer to it, whatever its status.
   *
   * target is the path and query exactly as it should go on the wire, starting with '/'.
   * body is a string, which is sent as UTF-8, or a Uint8Array, an ArrayBuffer or a view of one. Anything
   * else is a TypeError.
   * The method is sent in upper case, which is how it is signed.
   * A 401 is tried once more with a new token and a new proof, which covers a token that expired or was
   * replaced. If the host refuses to issue that new token, BamError is thrown.
   * Authorization and the proof headers are the client's: a header of the same name in headers is not
   * sent.
   */
  async send(method, target, { body = new Uint8Array(0), headers = {}, proof = true } = {}) {
    const bytes = bodyBytes(body);
    const verb = String(method).toUpperCase();
    const [used, response] = await this.#sendOnce(verb, target, bytes, headers, proof, undefined);
    if (response.status === 401 && this.#serverTokens) {
      return (await this.#sendOnce(verb, target, bytes, headers, proof, used))[1];
    }
    return response;
  }

  async #sendOnce(method, target, body, headers, proof, refused) {
    const sent = {};
    for (const [name, value] of Object.entries(headers ?? {})) {
      if (!OWN_HEADERS.includes(name.toLowerCase())) sent[name] = value;
    }
    const token = await this.token({ renew: refused !== undefined, refused });
    sent.Authorization = 'Bearer ' + token;
    if (proof) Object.assign(sent, await this.#proofs.sign(method, target, body));
    return [token, await this.#transport.send(method, target, sent, body)];
  }

  /**
   * Calls an operation the host serves and returns its result.
   *
   * operation is "<type full name>+<method name>, <assembly name>", for example
   * "Sample.Greeter+Greet, Sample". Throws BamError for any answer but 200, and for a 200 whose body is
   * not JSON. An empty 200 body gives null.
   *
   * format names the value format to ask for, such as "bam-wire/1"; it goes in the envelope as Format. A 200
   * that doesn't carry the same Bam-Wire-Format header is then a BamError with mayHaveRun set, because the
   * host may have run the operation and answered in another format. It is not tried again. A refusal is a
   * BamError with the host's status and reason, whatever its headers.
   *
   * With requireBody, for an operation whose result is described, an empty 200 is a BamError with mayHaveRun set
   * rather than null, so an emptied reply can't pass for a real null. A body that is cut off or stalls after the
   * status arrived is a BamError with that status, the original error as its cause, and mayHaveRun set after a 200.
   */
  async invoke(operation, parameters = {}, { format, requireBody = false } = {}) {
    const envelope = { OperationIdentifier: operation, Arguments: parameters ?? {} };
    if (format !== undefined) {
      if (typeof format !== 'string' || !format) throw new TypeError('format is the name of a value format, such as bam-wire/1.');
      envelope.Format = format;
    }
    const body = utf8(JSON.stringify(envelope));
    let response;
    try {
      response = await this.send('POST', this.#paths.invoke, { body, headers: { 'Content-Type': JSON_TYPE } });
    } catch (error) {
      if (!(error instanceof IncompleteAnswerError)) throw error;
      // The status arrived and the body didn't. After a 200 the operation may have run.
      const ran = error.status === 200;
      throw new BamError(error.status, 'The host\'s answer was cut off or stalled before it ended.' +
        (ran ? ' The operation may have run; it was not tried again.' : ''), null, { mayHaveRun: ran, cause: error });
    }
    if (response.status !== 200) throw refusalOf(response);
    if (format !== undefined && response.header('Bam-Wire-Format') !== format) {
      throw new BamError(response.status, `The host answered without "Bam-Wire-Format: ${format}", so its answer can't be ` +
        'read. The operation may have run; it was not tried again.', null, { mayHaveRun: true });
    }
    const text = new TextDecoder('utf-8').decode(response.body).trim();
    if (!text && requireBody) {
      throw new BamError(response.status, 'The host\'s answer was empty where a result was expected. The operation may ' +
        'have run; it was not tried again.', null, { mayHaveRun: true });
    }
    return text ? readJson(response, 'the operation', { mayHaveRun: true }) : null;
  }
}
