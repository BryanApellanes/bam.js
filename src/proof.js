// The request proof: four headers that sign one request with the actor's key.
import { compose } from './canonical.js';
import { b64Encode, toHex, utf8 } from './encoding.js';

export const SIGNATURE_HEADER = 'X-Bam-Body-Signature';
export const ALGORITHM_HEADER = 'X-Bam-Body-Signature-Algorithm';
export const TIMESTAMP_HEADER = 'X-Bam-Timestamp';
export const NONCE_HEADER = 'X-Bam-Proof-Nonce';
export const ALGORITHM = 'SHA256WITHECDSA';

/** Signs requests for one actor key. Every call uses the current time and a nonce never used before. */
export class ProofSigner {
  #keyStore;
  #clock;
  #nonceSource;

  /** clock returns the time in seconds. nonceSource returns a nonce no earlier call returned. */
  constructor(keyStore, { clock = () => Date.now() / 1000, nonceSource } = {}) {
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
    const canonical = await compose(method, target, timestamp, nonce, body);
    const signature = await this.#keyStore.sign(utf8(canonical));
    return {
      [SIGNATURE_HEADER]: b64Encode(signature),
      [ALGORITHM_HEADER]: ALGORITHM,
      [TIMESTAMP_HEADER]: String(timestamp),
      [NONCE_HEADER]: nonce,
    };
  }
}
