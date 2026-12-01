// The request proof: four headers that sign one request with the actor's key.
import { KNOWN_VERSIONS, canonicalOrigin, compose } from './canonical.js';
import { b64Encode, toHex, utf8 } from './encoding.js';

export const SIGNATURE_HEADER = 'X-Bam-Body-Signature';
export const ALGORITHM_HEADER = 'X-Bam-Body-Signature-Algorithm';
export const TIMESTAMP_HEADER = 'X-Bam-Timestamp';
export const NONCE_HEADER = 'X-Bam-Proof-Nonce';
export const ALGORITHM = 'SHA256WITHECDSA';
/** Sent with a version 2 proof. Absent means version 1. */
export const PROOF_VERSION_HEADER = 'X-Bam-Proof-Version';

/** Signs requests for one actor key. Every call uses the current time and a nonce never used before. */
export class ProofSigner {
  #keyStore;
  #clock;
  #nonceSource;
  #version;
  #audience;

  /**
   * clock returns the time in seconds. nonceSource returns a nonce no earlier call returned.
   *
   * version is the canonical-request version to sign, 1 (the default) or 2. A version 2 proof names the host
   * it is for: audience is that host's origin as its operator configured it, and is required for version 2.
   * The version is the caller's choice alone; a host's Bam-Proof-Versions answer never changes it.
   */
  constructor(keyStore, { clock = () => Date.now() / 1000, nonceSource, version = 1, audience } = {}) {
    if (!KNOWN_VERSIONS.includes(version)) throw new Error('The proof version must be 1 or 2.');
    if (version === 2 && (audience === undefined || audience === null)) {
      throw new Error("A version 2 proof needs an audience: the host's origin, as its operator configured it.");
    }
    this.#version = version;
    this.#audience = version === 2 ? canonicalOrigin(audience) : undefined;
    this.#keyStore = keyStore;
    this.#clock = clock;
    this.#nonceSource = nonceSource ?? (() => toHex(crypto.getRandomValues(new Uint8Array(16))));
  }

  /**
   * The proof headers for a request.
   *
   * target is the request target exactly as it will be sent: path and query, starting with '/'.
   * body is the exact bytes that will be sent. A proof is good for one request; sign again to retry.
   */
  async sign(method, target, body = new Uint8Array(0)) {
    const timestamp = Math.floor(this.#clock());
    const nonce = this.#nonceSource();
    const canonical = await compose(method, target, timestamp, nonce, body, { version: this.#version, audience: this.#audience });
    const signature = await this.#keyStore.sign(utf8(canonical));
    const headers = {
      [SIGNATURE_HEADER]: b64Encode(signature),
      [ALGORITHM_HEADER]: ALGORITHM,
      [TIMESTAMP_HEADER]: String(timestamp),
      [NONCE_HEADER]: nonce,
    };
    if (this.#version === 2) headers[PROOF_VERSION_HEADER] = '2';
    return headers;
  }

  /** The version this signer signs. */
  get version() {
    return this.#version;
  }

  /** The canonical audience a version 2 proof names, or undefined for version 1. */
  get audience() {
    return this.#audience;
  }
}
