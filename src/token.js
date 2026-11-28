// Tokens: three base64url segments, signed with ECDSA P-256 in DER.
//
// The header says ES256, but the signature is ASN.1 DER, not the raw r||s a JOSE library writes, so these
// are made and checked here and not with a JWT library. See "Tokens" in bam.protocol's spec/actor-auth.md.
import { b64urlDecode, b64urlEncode, fromUtf8, toHex, utf8 } from './encoding.js';
import { verify } from './keys.js';

const HEADER = '{"alg":"ES256","typ":"JWT"}';
export const DEFAULT_CLIENT_TOKEN_SECONDS = 120;

/** Writes a token for the claims. sign returns a DER signature over the bytes it is given. */
export async function encodeToken(claims, sign) {
  const signingInput = b64urlEncode(utf8(HEADER)) + '.' + b64urlEncode(utf8(JSON.stringify(claims)));
  return signingInput + '.' + b64urlEncode(await sign(utf8(signingInput)));
}

/**
 * Reads a token's claims, as the host reads them. It does not check the signature.
 *
 * Throws for anything the host would not read: sub, sid, iss, iat and exp are all required, the first
 * three as strings and the last two as whole numbers.
 */
export function decodeToken(token) {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3) throw new Error('A token has three segments.');
  let claims;
  try {
    claims = JSON.parse(fromUtf8(b64urlDecode(parts[1])));
  } catch {
    throw new Error("A token's payload is JSON in base64url.");
  }
  if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) {
    throw new Error("A token's payload is a JSON object.");
  }
  for (const name of ['sub', 'sid', 'iss']) {
    if (typeof claims[name] !== 'string') throw new Error(`A token's ${name} claim is a string.`);
  }
  for (const name of ['iat', 'exp']) {
    if (!Number.isSafeInteger(claims[name])) throw new Error(`A token's ${name} claim is a whole number.`);
  }
  return claims;
}

/** Whether the token's signature is the key's, over the header and payload as written. Never throws. */
export async function verifyToken(token, spki) {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3) return false;
  let signature;
  try {
    signature = b64urlDecode(parts[2]);
  } catch {
    return false;
  }
  return verify(spki, utf8(parts[0] + '.' + parts[1]), signature);
}

/**
 * A short token the actor signs with its own key, to trade for a server token.
 *
 * The host refuses one that lives longer than five minutes, and one whose audience is not the host's.
 * now is in seconds.
 */
export async function clientToken(keyStore, handle, { audience, lifetimeSeconds = DEFAULT_CLIENT_TOKEN_SECONDS, now } = {}) {
  const issued = Math.floor(now ?? Date.now() / 1000);
  const claims = {
    sub: handle,
    sid: toHex(crypto.getRandomValues(new Uint8Array(16))),
    iss: 'client',
    iat: issued,
    exp: issued + Math.floor(lifetimeSeconds),
  };
  if (audience) claims.aud = audience;
  return encodeToken(claims, (data) => keyStore.sign(data));
}
