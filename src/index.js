// bam.js: the JavaScript client for the Bam protocol's actor auth, for the browser and for Node.
//
// Everything here uses WebCrypto and fetch only. Key stores that need more are separate modules:
// bam.js/browser (IndexedDB) and bam.js/node (a key file).
export { ActorClient, BamError } from './client.js';
export { MemoryActorKeyStore, canonicalSpki, fingerprintOf, publicKeyPem, verify } from './keys.js';
export { ProofSigner, SIGNATURE_HEADER, ALGORITHM_HEADER, TIMESTAMP_HEADER, NONCE_HEADER, ALGORITHM, PROOF_VERSION_HEADER } from './proof.js';
export { clientToken, decodeToken, encodeToken, verifyToken } from './token.js';
export { FetchTransport, Response } from './transport.js';
export {
  KNOWN_VERSIONS, VERSION, VERSION_2, bodyDigest, canonicalOrigin, compose, isOriginForm, isWellFormedNonce, splitTarget,
  tryCanonicalOrigin,
} from './canonical.js';
export { b64Decode, b64Encode, b64urlDecode, b64urlEncode, bodyBytes, derToRaw, fromHex, rawToDer, toHex, utf8 } from './encoding.js';
