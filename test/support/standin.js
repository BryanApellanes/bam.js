// A stand-in Bam host for tests. It judges tokens and request proofs by the rules in the specification.
//
// vectors.test.js holds judgeProof to the verdicts recorded for the real host, so the flow tests that use
// this host are not just the client agreeing with itself. It uses WebCrypto only, so it runs in a browser
// page as well as in Node; test/support/serve.js puts it on a socket.
import {
  MemoryActorKeyStore, Response, b64Decode, canonicalSpki, compose, decodeToken, encodeToken, fingerprintOf,
  isOriginForm, isWellFormedNonce, utf8, verify, verifyToken,
} from '../../src/index.js';

export const MAX_AGE_SECONDS = 300;
const ALLOWED_ALGORITHMS = ['sha256withecdsa'];
const JSON_TYPE = 'application/json';

/**
 * Whether a host accepts this request's proof. headers has lower-case names.
 *
 * acceptedVersions is the versions the host accepts (default: 1, as a host with default settings); audience
 * is the host's canonical origin, which a version 2 proof must name.
 */
export async function judgeProof(method, target, body, headers, publicKey, now, seenNonces, maxAge = MAX_AGE_SECONDS,
  { acceptedVersions = [1], audience } = {}) {
  const signature = headers['x-bam-body-signature'] ?? '';
  const timestamp = headers['x-bam-timestamp'] ?? '';
  const nonce = headers['x-bam-proof-nonce'] ?? '';
  const algorithm = headers['x-bam-body-signature-algorithm'] || 'SHA256WITHECDSA';
  if (!signature.trim() || !/^[0-9]+$/.test(timestamp) || !isWellFormedNonce(nonce)) return false;
  if (Math.abs(Number(timestamp) - now) > maxAge || !isOriginForm(target)) return false;
  if (!ALLOWED_ALGORITHMS.includes(algorithm.trim().toLowerCase())) return false;
  const versionText = headers['x-bam-proof-version'];
  // Absent means 1. Present, it is one digit: '02' and '3' are refused, not read as 2 or ignored.
  if (versionText !== undefined && versionText !== '1' && versionText !== '2') return false;
  const version = versionText === undefined ? 1 : Number(versionText);
  if (!acceptedVersions.includes(version)) return false;
  let der;
  let canonical;
  try {
    der = b64Decode(signature);
    canonical = await compose(method, target, Number(timestamp), nonce, body, version === 2 ? { version, audience } : {});
  } catch {
    return false;
  }
  if (!(await verify(publicKey, utf8(canonical), der))) return false;
  if (seenNonces.has(nonce)) return false;
  seenNonces.add(nonce);
  return true;
}

function answer(status, body, contentType = JSON_TYPE, extra = {}) {
  const bytes = body instanceof Uint8Array ? body : utf8(typeof body === 'string' ? body : JSON.stringify(body));
  return { status, body: bytes, contentType, extra, json: !(body instanceof Uint8Array) && typeof body !== 'string' };
}

const NOTHING = new Uint8Array(0);

/** Registered actors are admitted only when admit(handle) is called, unless admitEveryone is set. */
export class StandInHost {
  constructor({ audience = 'https://standin.test', clock = () => Date.now() / 1000, tokenSeconds = 2700,
    admitEveryone = false, acceptedProofVersions = [1], requestProofAudience } = {}) {
    this.audience = audience;
    this.acceptedProofVersions = acceptedProofVersions;
    this.requestProofAudience = requestProofAudience;
    this.clock = clock;
    this.tokenSeconds = tokenSeconds;
    this.admitEveryone = admitEveryone;
    this.serverKey = null;
    this.registered = new Map();
    this.admitted = new Set();
    this.nonces = new Map();
    this.requestLines = [];
    this.tokensIssued = 0;
    this.refuseNextWith = null;
    // Extra endpoints a test adds: target -> async ({ method, target, headers, body, actor }) => ({ status, body,
    // contentType?, headers? }). publicRoutes answer without a token; routes after the token and proof are judged.
    this.publicRoutes = new Map();
    this.routes = new Map();
  }

  async #route(handler, request) {
    const reply = await handler(request);
    return answer(reply.status, reply.body ?? NOTHING, reply.contentType === undefined ? JSON_TYPE : reply.contentType, reply.headers ?? {});
  }

  admit(handle) {
    this.admitted.add(handle);
  }

  async replaceServerKey() {
    this.serverKey = await MemoryActorKeyStore.create();
  }

  /** A transport that hands requests straight to this host, with no socket. */
  transport() {
    return {
      send: async (method, target, headers, body) => {
        const lowered = {};
        for (const [name, value] of Object.entries(headers)) lowered[name.toLowerCase()] = value;
        const reply = await this.respond(method, target, lowered, body ?? NOTHING);
        const received = { ...Object.fromEntries(Object.entries(reply.extra).map(([n, v]) => [n.toLowerCase(), v])) };
        if (reply.contentType !== null) received['content-type'] = reply.contentType;
        return new Response(reply.status, received, reply.body);
      },
    };
  }

  #isAdmitted(handle) {
    return this.admitEveryone || this.admitted.has(handle);
  }

  async respond(method, target, headers, body) {
    this.requestLines.push(`${method} ${target} HTTP/1.1`);
    if (this.serverKey === null) await this.replaceServerKey();
    const failure = answer(401, { messages: ['Authentication failed.'] });
    let request = null;
    if (target === '/actor/register' || target === '/actor/token') {
      // What the host answers before a handler runs: see "Answers before the handler" in the specification.
      const contentType = headers['content-type'];
      if (contentType === undefined) return answer(415, NOTHING, null);
      if (contentType.split(';')[0].trim().toLowerCase() !== JSON_TYPE) {
        return answer(401, 'Authentication failed.', 'text/plain');
      }
      const required = target === '/actor/register' ? ['keysethandle', 'publicrsakeypem', 'publicecckeypem'] : ['clienttoken'];
      try {
        const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
        request = Object.fromEntries(Object.entries(parsed).map(([name, value]) => [name.toLowerCase(), value]));
      } catch {
        return answer(400, NOTHING, null);
      }
      if (required.some((name) => typeof request[name] !== 'string')) return answer(400, NOTHING, null);
    }
    if (target === '/actor/register') {
      const handle = request.keysethandle;
      const refused = answer(400, { messages: ['Registration was not accepted.'] });
      if (this.registered.has(handle)) return refused;
      try {
        this.registered.set(handle, canonicalSpki(request.publicecckeypem));
      } catch {
        return refused;
      }
      return answer(200, { keySetHandle: handle });
    }
    if (target === '/actor/token') {
      const actor = await this.#clientTokenActor(request.clienttoken);
      return actor === null ? failure : answer(200, await this.#issue(actor));
    }

    if (this.publicRoutes.has(target)) return this.#route(this.publicRoutes.get(target), { method, target, headers, body, actor: null });
    const actor = await this.#bearerActor(headers.authorization ?? '');
    if (actor === null) return answer(401, 'Authentication failed.', 'text/plain');
    if (this.refuseNextWith !== null) {
      const status = this.refuseNextWith;
      this.refuseNextWith = null;
      return answer(status, { detail: 'retry later' }, 'application/problem+json', { 'Retry-After': '30' });
    }
    if (!this.nonces.has(actor)) this.nonces.set(actor, new Set());
    const accepted = await judgeProof(method, target, body, headers, this.registered.get(actor),
      Math.floor(this.clock()), this.nonces.get(actor), MAX_AGE_SECONDS,
      { acceptedVersions: this.acceptedProofVersions, audience: this.requestProofAudience });
    if (!accepted) return answer(401, { detail: 'Request proof failed.' }, 'application/problem+json');
    const path = target.split('?')[0];
    if (this.routes.has(path)) return this.#route(this.routes.get(path), { method, target, headers, body, actor });
    if (path === '/invoke') {
      const envelope = JSON.parse(new TextDecoder().decode(body));
      if (envelope.OperationIdentifier !== 'Sample.Greeter+Greet, Sample') {
        return answer(461, { detail: 'The operation is not available.' }, 'application/problem+json');
      }
      return answer(200, { Greeting: `Hello, ${envelope.Arguments.name}, from ${actor}` });
    }
    return answer(200, { method, target, bytes: body.length, hex: Array.from(body, (byte) => byte.toString(16).padStart(2, '0')).join('') });
  }

  async #clientTokenActor(token) {
    let claims;
    try {
      claims = decodeToken(token);
    } catch {
      return null;
    }
    const now = this.clock();
    const timesOk = claims.exp - claims.iat <= 300 && claims.iat - 60 <= now && now <= claims.exp + 60;
    const handle = claims.sub;
    if (!timesOk || claims.aud !== this.audience || !this.registered.has(handle)) return null;
    if (!(await verifyToken(token, this.registered.get(handle))) || !this.#isAdmitted(handle)) return null;
    return handle;
  }

  async #issue(handle) {
    const now = Math.floor(this.clock());
    const fingerprint = await fingerprintOf(this.registered.get(handle));
    const claims = { sub: handle, sid: this.tokensIssued.toString(16).padStart(32, '0'), iss: 'bam', iat: now,
      exp: now + this.tokenSeconds, kfp: fingerprint };
    this.tokensIssued += 1;
    return {
      token: await encodeToken(claims, (data) => this.serverKey.sign(data)),
      expiresUtc: new Date((now + this.tokenSeconds) * 1000).toISOString().replace(/\.\d+Z$/, '+00:00'),
      keyFingerprint: fingerprint,
    };
  }

  async #bearerActor(authorization) {
    if (!authorization.toLowerCase().startsWith('bearer ')) return null;
    const token = authorization.slice(7).trim();
    if (!(await verifyToken(token, this.serverKey.publicKey()))) return null;
    let claims;
    try {
      claims = decodeToken(token);
    } catch {
      return null;
    }
    const handle = claims.sub;
    if (claims.iss !== 'bam' || !this.registered.has(handle) || !this.#isAdmitted(handle)) return null;
    const now = this.clock();
    if (!(claims.iat - 60 <= now && now <= claims.exp + 60)) return null;
    if (claims.kfp !== (await fingerprintOf(this.registered.get(handle)))) return null;
    return handle;
  }
}
