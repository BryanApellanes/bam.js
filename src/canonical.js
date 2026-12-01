// The text a request proof signs. See "Request proof" in bam.protocol's spec/actor-auth.md.
import { toHex } from './encoding.js';

export const VERSION = 'BAM-REQUEST-PROOF-1';
/** Version 2 signs the receiving host's canonical origin on the line after the version line (bam.protocol#112). */
export const VERSION_2 = 'BAM-REQUEST-PROOF-2';
/** The canonical-request versions that exist. A host says which it accepts; a client never lowers its own for that. */
export const KNOWN_VERSIONS = Object.freeze([1, 2]);
const NONCE = /^[A-Za-z0-9_-]{16,128}$/;
const DEFAULT_PORTS = { http: '80', https: '443' };

/**
 * An origin in the canonical form a version 2 proof signs, or null when the value is not such an origin.
 *
 * scheme://host[:port], with the scheme and host lower-case and the port only when it is not the scheme's
 * default. The text must be printable ASCII with no user information, path, query or fragment (a single
 * trailing '/' is allowed). An internationalised host is written in its xn-- form, so no client depends on
 * an IDNA variant. A host must already be written the way it canonicalises: '127.1', '0x7f.0.0.1', an
 * uncompressed IPv6 address and a zone id are refused rather than rewritten. These are the rules of
 * CanonicalRequest.TryCanonicalOrigin in bam.protocol, pinned by spec/vectors/request-proof-v2.json.
 */
export function tryCanonicalOrigin(origin) {
  if (typeof origin !== 'string' || origin.length === 0) return null;
  for (const c of origin) {
    const code = c.codePointAt(0);
    if (code <= 0x20 || code > 0x7e || c === '@') return null;
  }
  const schemeEnd = origin.indexOf('://');
  if (schemeEnd <= 0) return null;
  // Anything after the authority other than one '/' is a path, query or fragment. Checked on the text,
  // because 'https://x/?' and 'https://x/#' parse with an empty query and fragment.
  const afterScheme = origin.slice(schemeEnd + 3);
  const delimiter = afterScheme.search(/[/?#]/);
  if (delimiter >= 0 && afterScheme.slice(delimiter) !== '/') return null;
  const authority = delimiter >= 0 ? afterScheme.slice(0, delimiter) : afterScheme;
  const portStart = authority.lastIndexOf(':');
  const hasPort = portStart > authority.lastIndexOf(']');
  if (hasPort && !/^[1-9][0-9]*$/.test(authority.slice(portStart + 1))) return null;
  let url;
  try {
    url = new URL(origin);
  } catch {
    return null;
  }
  const scheme = url.protocol.slice(0, -1);
  // Compared by name: `in` would also find Object.prototype's members, and accept 'constructor://x'.
  if ((scheme !== 'http' && scheme !== 'https') || url.username !== '' || url.password !== '' || url.hostname === '') return null;
  // A trailing dot names the same host but would canonicalise as a different origin.
  if (url.hostname.endsWith('.')) return null;
  const host = url.hostname.toLowerCase();
  const writtenHost = (hasPort ? authority.slice(0, portStart) : authority).toLowerCase();
  if (writtenHost !== host) return null;
  return url.port === '' || url.port === DEFAULT_PORTS[scheme] ? `${scheme}://${host}` : `${scheme}://${host}:${url.port}`;
}

/** tryCanonicalOrigin, throwing when the value is not an origin. */
export function canonicalOrigin(origin) {
  const canonical = tryCanonicalOrigin(origin);
  if (canonical === null) {
    throw new Error('The audience must be an origin in ASCII: http or https, a host (an internationalised one in its xn-- form), ' +
      'an optional port, and no path, query, fragment or user information (for example https://www.bamapps.net).');
  }
  return canonical;
}

/** A proof covers only a target that starts with '/' and holds no fragment. */
export function isOriginForm(target) {
  return typeof target === 'string' && target.length > 0 && target[0] === '/' && !target.includes('#');
}

/** Splits a request target at its first '?'. The query keeps its '?'. Nothing is decoded or normalised. */
export function splitTarget(target) {
  if (!isOriginForm(target)) {
    throw new Error("A request proof covers only a target that starts with '/' and has no fragment.");
  }
  const question = target.indexOf('?');
  if (question < 0) return [target, ''];
  return [target.slice(0, question), target.slice(question)];
}

/** Lowercase hex SHA-256 of the exact body bytes. */
export async function bodyDigest(body) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', body)));
}

/** 16 to 128 characters of A-Z, a-z, 0-9, '-' and '_'. */
export function isWellFormedNonce(nonce) {
  return typeof nonce === 'string' && NONCE.test(nonce) && !nonce.includes('\n');
}

/**
 * The text a proof signs, its fields joined by a line feed with no line feed at the end.
 *
 * Version 1 has seven fields. Version 2 puts the receiving host's canonical origin (audience) after the
 * version line and keeps the other six; the audience is canonicalised here, and refused when it is not an
 * origin. Version 1 takes no audience.
 */
export async function compose(method, target, timestamp, nonce, body, { version = 1, audience } = {}) {
  if (!KNOWN_VERSIONS.includes(version)) throw new Error('The proof version must be 1 or 2.');
  if (version === 1 && audience !== undefined && audience !== null) throw new Error('A version 1 proof names no audience.');
  const origin = version === 2 ? canonicalOrigin(audience) : null;
  if (typeof method !== 'string' || method.trim() === '') throw new Error('A method is required.');
  if (!isWellFormedNonce(nonce)) {
    throw new Error("The nonce must be 16 to 128 characters of A-Z, a-z, 0-9, '-' or '_'.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error('The timestamp is whole seconds.');
  if (/[\r\n]/.test(method) || (typeof target === 'string' && /[\r\n]/.test(target))) {
    throw new Error('The method and target must not contain line breaks.');
  }
  const [path, query] = splitTarget(target);
  const fields = [method.toUpperCase(), path, query, String(timestamp), nonce, await bodyDigest(body)];
  return (version === 2 ? [VERSION_2, origin, ...fields] : [VERSION, ...fields]).join('\n');
}
