// Where the actor's P-256 key lives, and what is done with it: signing, and naming its public half.
import { b64Decode, b64Encode, derToRaw, fromHex, rawToDer, toHex } from './encoding.js';

const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' };
const SIGN = { name: 'ECDSA', hash: 'SHA-256' };

// The DER SubjectPublicKeyInfo of a P-256 key, named-curve form, up to its 65-byte uncompressed point.
const SPKI_PREFIX = fromHex('3059301306072a8648ce3d020106082a8648ce3d030107034200');
// The same with a 33-byte compressed point.
const COMPRESSED_PREFIX = fromHex('3039301306072a8648ce3d020106082a8648ce3d030107032200');
// The same with the curve written out in full (explicit parameters, with the standard seed and cofactor).
const EXPLICIT_PREFIX = fromHex(
  '3082014b3082010306072a8648ce3d02013081f7020101302c06072a8648ce3d0101022100ffffffff00000001000000' +
  '000000000000000000ffffffffffffffffffffffff305b0420ffffffff00000001000000000000000000000000ffffff' +
  'fffffffffffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b031500c49d' +
  '360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a139' +
  '45d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000' +
  'ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101034200');

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

function startsWith(bytes, prefix) {
  return bytes.length >= prefix.length && prefix.every((byte, index) => bytes[index] === byte);
}

function toNumber(bytes) {
  return BigInt('0x' + (toHex(bytes) || '0'));
}

function power(base, exponent) {
  let result = 1n;
  let factor = base % P;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * factor) % P;
    factor = (factor * factor) % P;
  }
  return result;
}

function curveRight(x) {
  return (((x * x) % P) * x + (P - 3n) * x + B) % P;
}

// Public values only pass through here, so this arithmetic needs no care about timing.
function decompress(point) {
  const x = toNumber(point.subarray(1));
  if (x >= P || (point[0] !== 2 && point[0] !== 3)) throw new Error('Not a P-256 public key.');
  const right = curveRight(x);
  let y = power(right, (P + 1n) / 4n);
  if ((y * y) % P !== right) throw new Error('Not a P-256 public key.');
  if (Number(y & 1n) !== (point[0] & 1)) y = P - y;
  const out = new Uint8Array(65);
  out[0] = 4;
  out.set(point.subarray(1), 1);
  out.set(fromHex(y.toString(16).padStart(64, '0')), 33);
  return out;
}

function pemBody(text) {
  const lines = text.trim().split(/\r?\n/).map((line) => line.trim());
  if (lines[0] !== '-----BEGIN PUBLIC KEY-----' || lines.at(-1) !== '-----END PUBLIC KEY-----') {
    throw new Error('Not a P-256 public key.');
  }
  try {
    return b64Decode(lines.slice(1, -1).join(''));
  } catch {
    throw new Error('Not a P-256 public key.');
  }
}

/**
 * The one canonical encoding of a P-256 public key: its named-curve SubjectPublicKeyInfo with an
 * uncompressed point, 91 bytes. Accepts DER bytes or PEM text, with the point compressed or not, or with
 * the curve written out in full. Anything else throws.
 */
export function canonicalSpki(spki) {
  const der = typeof spki === 'string' ? pemBody(spki) : spki;
  if (!(der instanceof Uint8Array)) throw new Error('Not a P-256 public key.');
  let point;
  if (der.length === SPKI_PREFIX.length + 65 && startsWith(der, SPKI_PREFIX)) {
    point = der.subarray(SPKI_PREFIX.length);
  } else if (der.length === EXPLICIT_PREFIX.length + 65 && startsWith(der, EXPLICIT_PREFIX)) {
    point = der.subarray(EXPLICIT_PREFIX.length);
  } else if (der.length === COMPRESSED_PREFIX.length + 33 && startsWith(der, COMPRESSED_PREFIX)) {
    point = decompress(der.subarray(COMPRESSED_PREFIX.length));
  } else {
    throw new Error('Not a P-256 public key.');
  }
  const x = toNumber(point.subarray(1, 33));
  const y = toNumber(point.subarray(33));
  if (point[0] !== 4 || x >= P || y >= P || (y * y) % P !== curveRight(x)) throw new Error('Not a P-256 public key.');
  const out = new Uint8Array(SPKI_PREFIX.length + 65);
  out.set(SPKI_PREFIX, 0);
  out.set(point, SPKI_PREFIX.length);
  return out;
}

/**
 * Lowercase hex SHA-256 of the key's canonical SubjectPublicKeyInfo. Every encoding of one key has this one
 * fingerprint. It is what the host reports as keyFingerprint.
 */
export async function fingerprintOf(spki) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', canonicalSpki(spki))));
}

/** PEM text for a public key, in the named-curve form registration sends. */
export function publicKeyPem(spki) {
  const body = b64Encode(canonicalSpki(spki));
  return '-----BEGIN PUBLIC KEY-----\n' + body.match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----\n';
}

/** Whether a DER signature is the key's ECDSA signature over SHA-256 of data. Never throws. */
export async function verify(spki, data, derSignature) {
  try {
    const key = await crypto.subtle.importKey('spki', canonicalSpki(spki), ECDSA, false, ['verify']);
    return await crypto.subtle.verify(SIGN, key, derToRaw(derSignature), data);
  } catch {
    return false;
  }
}

/**
 * Keeps the actor's key pair in memory. The private half is used here and never handed out.
 *
 * A key store has four members: publicKey() gives the canonical SubjectPublicKeyInfo bytes, publicKeyPem()
 * the same as PEM, fingerprint() its fingerprint, and sign(bytes) an ECDSA signature over SHA-256 of the
 * bytes as ASN.1 DER. Any object with those four works as a key store.
 */
export class MemoryActorKeyStore {
  #privateKey;
  #spki;

  constructor(privateKey, spki) {
    this.#privateKey = privateKey;
    this.#spki = spki;
  }

  /** A new key that lives only in this page or process, and cannot be exported. */
  static async create() {
    return MemoryActorKeyStore.fromKeyPair(await crypto.subtle.generateKey(ECDSA, false, ['sign']));
  }

  /** Wraps a WebCrypto ECDSA P-256 key pair. The private key needs the sign usage only. */
  static async fromKeyPair(pair) {
    if (pair?.privateKey?.algorithm?.name !== 'ECDSA' || pair.privateKey.algorithm.namedCurve !== 'P-256') {
      throw new Error('The actor-auth wire uses ECDSA P-256 keys.');
    }
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
    return new MemoryActorKeyStore(pair.privateKey, canonicalSpki(spki));
  }

  /** Reads a private key from a JSON Web Key with d, x and y. The key it keeps cannot be exported. */
  static async fromJwk(jwk) {
    const fields = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
    const privateKey = await crypto.subtle.importKey('jwk', { ...fields, d: jwk.d }, ECDSA, false, ['sign']);
    const publicKey = await crypto.subtle.importKey('jwk', fields, ECDSA, true, ['verify']);
    return MemoryActorKeyStore.fromKeyPair({ privateKey, publicKey });
  }

  /** Reads a private key from unencrypted PKCS#8 DER bytes. The key it keeps cannot be exported. */
  static async fromPkcs8(pkcs8) {
    // WebCrypto gives no way from a private key to its public half but through an export.
    const exportable = await crypto.subtle.importKey('pkcs8', pkcs8, ECDSA, true, ['sign']);
    return MemoryActorKeyStore.fromJwk(await crypto.subtle.exportKey('jwk', exportable));
  }

  publicKey() {
    return this.#spki.slice();
  }

  publicKeyPem() {
    return publicKeyPem(this.#spki);
  }

  fingerprint() {
    return fingerprintOf(this.#spki);
  }

  async sign(data) {
    return rawToDer(new Uint8Array(await crypto.subtle.sign(SIGN, this.#privateKey, data)));
  }
}
