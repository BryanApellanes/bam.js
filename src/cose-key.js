// Checks an encoded COSE_Key (RFC 9052 section 7) the way bam.encryption's CoseKey.Parse does: well-formed CBOR, one
// map, and a supported key in it. An account key chain's add-recovery entry carries one, and an entry whose key
// doesn't read is malformed. This only checks; nothing here uses the key.

const MAXIMUM_DEPTH = 32;
const KEY_TYPE_EC2 = 2;
const KEY_TYPE_RSA = 3;
// COSE algorithm: [key type, curve, coordinate bytes]. RS256 has no curve.
const ALGORITHMS = new Map([
  [-7, [KEY_TYPE_EC2, 1, 32]],
  [-35, [KEY_TYPE_EC2, 2, 48]],
  [-36, [KEY_TYPE_EC2, 3, 66]],
  [-257, [KEY_TYPE_RSA, null, null]],
]);
const MINIMUM_RSA_MODULUS_BYTES = 256;
const LONG_MAX = 2n ** 63n - 1n;

/** Why the bytes aren't a supported COSE_Key, or null when they are. Never throws for bad input. */
export function coseKeyProblem(encoded) {
  let value;
  try {
    const cursor = { bytes: encoded, position: 0 };
    value = readItem(cursor, 0);
    if (cursor.position !== encoded.length) return 'COSE_Key is not well-formed CBOR: bytes after the data item.';
  } catch (error) {
    return 'COSE_Key is not well-formed CBOR: ' + error.message;
  }
  if (value.type !== 'map') return 'COSE_Key must be a CBOR map.';
  const integer = (label) => value.entries.find(([key]) => key.type === 'integer' && key.value === BigInt(label))?.[1];
  const kty = integer(1);
  const alg = integer(3);
  if (kty?.type !== 'integer') return "COSE_Key is missing integer parameter 'kty'.";
  if (alg?.type !== 'integer') return "COSE_Key is missing integer parameter 'alg'.";
  const algorithm = ALGORITHMS.get(Number(alg.value));
  if (!algorithm) return `Unsupported COSE algorithm ${alg.value}.`;
  const [keyType, curve, size] = algorithm;
  if (kty.value !== BigInt(keyType)) return `COSE key type ${kty.value} does not match algorithm ${alg.value}.`;
  if (keyType === KEY_TYPE_EC2) {
    const crv = integer(-1);
    if (crv?.type !== 'integer') return "COSE_Key is missing integer parameter 'crv'.";
    if (crv.value !== BigInt(curve)) return `COSE curve ${crv.value} does not match algorithm ${alg.value}.`;
    const x = integer(-2);
    const y = integer(-3);
    if (x?.type !== 'bytes' || y?.type !== 'bytes') return 'COSE_Key is missing an EC2 coordinate.';
    return x.value.length === size && y.value.length === size ? null : `EC2 coordinates must be ${size} bytes each.`;
  }
  const n = integer(-1);
  const e = integer(-2);
  if (n?.type !== 'bytes' || e?.type !== 'bytes') return 'COSE_Key is missing an RSA parameter.';
  const modulus = n.value;
  const exponent = e.value;
  if (modulus.length < MINIMUM_RSA_MODULUS_BYTES || (modulus[0] & 0x80) === 0 || (modulus.at(-1) & 1) === 0) {
    return 'The RSA modulus must be an odd integer of at least 2048 bits, with its top bit set.';
  }
  if (exponent.length === 0 || exponent.length > 8 || exponent[0] === 0 || (exponent.at(-1) & 1) === 0 || (exponent.length === 1 && exponent[0] < 3)) {
    return 'The RSA exponent must be an odd integer of at least 3 and at most 8 bytes, with no leading zero byte.';
  }
  return null;
}

/**
 * The x and y coordinates of a COSE_Key that coseKeyProblem accepts and that names ES256 (so EC2 on P-256), or null.
 * Whether the point is on the curve is the caller's question.
 */
export function es256Coordinates(encoded) {
  if (!(encoded instanceof Uint8Array) || coseKeyProblem(encoded) !== null) return null;
  const entries = readItem({ bytes: encoded, position: 0 }, 0).entries;
  const integer = (label) => entries.find(([key]) => key.type === 'integer' && key.value === BigInt(label))?.[1];
  if (integer(3).value !== -7n) return null;
  return { x: integer(-2).value, y: integer(-3).value };
}

/**
 * Where the one CBOR data item starting at `start` ends, read as coseKeyProblem reads one (definite lengths, no repeated
 * map key, and the rest). Throws when the bytes there aren't one well-formed item.
 */
export function cborItemEnd(bytes, start) {
  const cursor = { bytes, position: start };
  readItem(cursor, 0);
  return cursor.position;
}

// One CBOR data item, as bam.encryption's CborReader reads it: definite lengths only, map keys integers or text and
// never repeated, integers within a signed 64-bit value, text strict UTF-8, tags read through.
function readItem(cursor, depth) {
  if (depth > MAXIMUM_DEPTH) throw new Error(`nesting deeper than ${MAXIMUM_DEPTH}.`);
  const initial = readByte(cursor);
  const major = initial >> 5;
  const additional = initial & 0x1f;
  switch (major) {
    case 0: {
      const value = argument(cursor, additional);
      if (value > LONG_MAX) throw new Error('an unsigned integer above the supported range.');
      return { type: 'integer', value };
    }
    case 1: {
      const value = argument(cursor, additional);
      if (value > LONG_MAX) throw new Error('a negative integer below the supported range.');
      return { type: 'integer', value: -1n - value };
    }
    case 2:
      return { type: 'bytes', value: readBytes(cursor, argument(cursor, additional)) };
    case 3: {
      const bytes = readBytes(cursor, argument(cursor, additional));
      try {
        return { type: 'text', value: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
      } catch {
        throw new Error('a text string that is not UTF-8.');
      }
    }
    case 4: {
      const count = length(cursor, argument(cursor, additional));
      const items = [];
      for (let i = 0; i < count; i++) items.push(readItem(cursor, depth + 1));
      return { type: 'array', items };
    }
    case 5: {
      const count = length(cursor, argument(cursor, additional));
      const entries = [];
      const seen = new Set();
      for (let i = 0; i < count; i++) {
        const key = readItem(cursor, depth + 1);
        if (key.type !== 'integer' && key.type !== 'text') throw new Error('map keys must be integers or text.');
        const name = key.type + ':' + String(key.value);
        if (seen.has(name)) throw new Error('a duplicate map key.');
        seen.add(name);
        entries.push([key, readItem(cursor, depth + 1)]);
      }
      return { type: 'map', entries };
    }
    case 6:
      argument(cursor, additional);
      return readItem(cursor, depth + 1);
    default:
      return simple(cursor, additional);
  }
}

function simple(cursor, additional) {
  if (additional <= 23) return { type: 'simple' };
  if (additional === 24) {
    if (readByte(cursor) < 32) throw new Error('a simple value below 32 must use the one-byte form.');
    return { type: 'simple' };
  }
  if (additional >= 25 && additional <= 27) {
    readBytes(cursor, BigInt(2 ** (additional - 24)));
    return { type: 'float' };
  }
  throw new Error(additional === 31 ? 'an unexpected break code.' : 'a reserved simple value encoding.');
}

function argument(cursor, additional) {
  if (additional < 24) return BigInt(additional);
  if (additional > 27) throw new Error(additional === 31 ? 'indefinite-length items are not supported.' : 'a reserved additional information value.');
  let value = 0n;
  for (let i = 0; i < 2 ** (additional - 24); i++) value = (value << 8n) | BigInt(readByte(cursor));
  return value;
}

function length(cursor, value) {
  if (value > BigInt(cursor.bytes.length - cursor.position)) throw new Error('a length past the end of the input.');
  return Number(value);
}

function readByte(cursor) {
  if (cursor.position >= cursor.bytes.length) throw new Error('the input ends early.');
  return cursor.bytes[cursor.position++];
}

function readBytes(cursor, count) {
  const size = length(cursor, count);
  const bytes = cursor.bytes.subarray(cursor.position, cursor.position + size);
  cursor.position += size;
  return bytes;
}
