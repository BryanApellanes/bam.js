// Byte encodings the wire uses: UTF-8, hex, base64, base64url without padding, and the two forms of an
// ECDSA signature.

const COORDINATE_BYTES = 32;
const BASE64URL = /^[A-Za-z0-9_-]*$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const HEX = /^([0-9a-fA-F]{2})*$/;
const encoder = new TextEncoder();

/** The UTF-8 bytes of a string. */
export function utf8(text) {
  return encoder.encode(text);
}

/**
 * The bytes of a request body: a string as UTF-8, a Uint8Array as it is, an ArrayBuffer or any other view
 * as a Uint8Array over the same bytes, a view of shared memory as a copy of its bytes, and nothing at all as
 * no bytes. Anything else is a TypeError, so a body is never signed as one thing and sent as another.
 */
export function bodyBytes(body) {
  if (body === undefined || body === null) return new Uint8Array(0);
  if (typeof body === 'string') return utf8(body);
  if (ArrayBuffer.isView(body)) {
    const view = body instanceof Uint8Array ? body : new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
    // Bytes in shared memory can change between signing and sending, and fetch does not send them as
    // bytes. A copy is what gets signed and sent.
    return Object.prototype.toString.call(body.buffer) === '[object ArrayBuffer]' ? view : new Uint8Array(view);
  }
  if (Object.prototype.toString.call(body) === '[object ArrayBuffer]') return new Uint8Array(body);
  throw new TypeError('The body is a string, a Uint8Array, an ArrayBuffer or a view of one.');
}

/** Reads UTF-8 strictly: bytes that are not UTF-8 throw. */
export function fromUtf8(bytes) {
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

/** Lower-case hex. */
export function toHex(bytes) {
  let text = '';
  for (const byte of bytes) text += byte.toString(16).padStart(2, '0');
  return text;
}

export function fromHex(text) {
  if (typeof text !== 'string' || !HEX.test(text)) throw new Error('Not hex.');
  const bytes = new Uint8Array(text.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

/** Standard base64, with padding. */
export function b64Encode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Reads standard base64 strictly: padding is required, and nothing outside the alphabet is accepted. */
export function b64Decode(text) {
  if (typeof text !== 'string' || text.length % 4 !== 0 || !BASE64.test(text)) throw new Error('Not base64.');
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Base64url without padding, as tokens use it. */
export function b64urlEncode(bytes) {
  return b64Encode(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** Reads base64url without padding. Padding, or any character outside the alphabet, is refused. */
export function b64urlDecode(text) {
  if (typeof text !== 'string' || !BASE64URL.test(text)) {
    throw new Error('Not base64url without padding.');
  }
  return b64Decode(text.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (text.length % 4)) % 4));
}

const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * Reads base64url without padding in its one spelling, or returns null: no padding, nothing outside the alphabet, and
 * the last character's unused bits zero, so no two texts name the same bytes. An empty text is null too.
 */
export function strictB64urlDecode(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length % 4 === 1) return null;
  let bits = 0;
  let count = 0;
  // Sized up front: a long line costs its bytes once, not a number per byte (bam.js#34 review).
  const out = new Uint8Array(Math.floor((text.length * 6) / 8));
  let written = 0;
  for (const c of text) {
    const index = BASE64URL_ALPHABET.indexOf(c);
    if (index < 0) return null;
    bits = ((bits << 6) | index) & 0xffffff;
    count += 6;
    if (count >= 8) {
      count -= 8;
      out[written++] = (bits >> count) & 0xff;
    }
  }
  if ((bits & ((1 << count) - 1)) !== 0) return null;
  return out;
}

function readInteger(der, offset) {
  if (der[offset] !== 0x02) throw new Error('Not a DER signature.');
  const length = der[offset + 1];
  const start = offset + 2;
  const end = start + length;
  if (length === 0 || length > COORDINATE_BYTES + 1 || end > der.length) throw new Error('Not a DER signature.');
  if (der[start] & 0x80) throw new Error('Not a DER signature.');
  if (length > 1 && der[start] === 0 && !(der[start + 1] & 0x80)) throw new Error('Not a DER signature.');
  const digits = der[start] === 0 ? der.subarray(start + 1, end) : der.subarray(start, end);
  if (digits.length > COORDINATE_BYTES) throw new Error('Not a DER signature.');
  const padded = new Uint8Array(COORDINATE_BYTES);
  padded.set(digits, COORDINATE_BYTES - digits.length);
  return [padded, end];
}

/** Turns a DER ECDSA signature, as the wire carries it, into the 64-byte r||s form WebCrypto reads. */
export function derToRaw(der) {
  if (!(der instanceof Uint8Array) || der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) {
    throw new Error('Not a DER signature.');
  }
  const [r, afterR] = readInteger(der, 2);
  const [s, afterS] = readInteger(der, afterR);
  if (afterS !== der.length) throw new Error('Not a DER signature.');
  const raw = new Uint8Array(2 * COORDINATE_BYTES);
  raw.set(r, 0);
  raw.set(s, COORDINATE_BYTES);
  return raw;
}

function writeInteger(digits) {
  let start = 0;
  while (start < digits.length - 1 && digits[start] === 0) start++;
  const trimmed = digits.subarray(start);
  const pad = trimmed[0] & 0x80 ? 1 : 0;
  const out = new Uint8Array(2 + pad + trimmed.length);
  out[0] = 0x02;
  out[1] = pad + trimmed.length;
  out.set(trimmed, 2 + pad);
  return out;
}

/** Turns a 64-byte r||s signature, as WebCrypto writes it, into the DER the wire carries. */
export function rawToDer(raw) {
  if (!(raw instanceof Uint8Array) || raw.length !== 2 * COORDINATE_BYTES) {
    throw new Error('A raw P-256 signature is 64 bytes.');
  }
  const r = writeInteger(raw.subarray(0, COORDINATE_BYTES));
  const s = writeInteger(raw.subarray(COORDINATE_BYTES));
  const der = new Uint8Array(2 + r.length + s.length);
  der[0] = 0x30;
  der[1] = r.length + s.length;
  der.set(r, 2);
  der.set(s, 2 + r.length);
  return der;
}
