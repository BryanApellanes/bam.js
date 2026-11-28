// The text a request proof signs. See "Request proof" in bam.protocol's spec/actor-auth.md.
import { toHex } from './encoding.js';

export const VERSION = 'BAM-REQUEST-PROOF-1';
const NONCE = /^[A-Za-z0-9_-]{16,128}$/;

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

/** The seven fields joined by a line feed, with no line feed at the end. */
export async function compose(method, target, timestamp, nonce, body) {
  if (typeof method !== 'string' || method.trim() === '') throw new Error('A method is required.');
  if (!isWellFormedNonce(nonce)) {
    throw new Error("The nonce must be 16 to 128 characters of A-Z, a-z, 0-9, '-' or '_'.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error('The timestamp is whole seconds.');
  if (/[\r\n]/.test(method) || (typeof target === 'string' && /[\r\n]/.test(target))) {
    throw new Error('The method and target must not contain line breaks.');
  }
  const [path, query] = splitTarget(target);
  return [VERSION, method.toUpperCase(), path, query, String(timestamp), nonce, await bodyDigest(body)].join('\n');
}
