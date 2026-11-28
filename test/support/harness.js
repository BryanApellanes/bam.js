// A small test harness that runs the same test files under node:test and in a browser page.
import { fromHex, toHex } from '../../src/index.js';

export const isNode = typeof process !== 'undefined' && Boolean(process.versions?.node);

const collected = [];
let nodeTest = null;
if (isNode) nodeTest = (await import('node:test')).test;

/** Declares a test. In Node it is handed to node:test; in a browser it is kept for run(). */
export function test(name, body) {
  if (nodeTest) nodeTest(name, body);
  else collected.push({ name, body });
}

/** Browser only: runs every declared test and returns one result for each. */
export async function run() {
  const results = [];
  for (const { name, body } of collected) {
    try {
      await body();
      results.push({ name, passed: true });
    } catch (error) {
      results.push({ name, passed: false, error: String(error?.stack ?? error) });
    }
  }
  return results;
}

function show(value) {
  if (value instanceof Uint8Array) return 'bytes:' + toHex(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function same(actual, expected) {
  if (actual instanceof Uint8Array && expected instanceof Uint8Array) return toHex(actual) === toHex(expected);
  if (Array.isArray(actual) && Array.isArray(expected)) {
    return actual.length === expected.length && actual.every((item, index) => same(item, expected[index]));
  }
  if (actual && expected && typeof actual === 'object' && typeof expected === 'object') {
    const keys = Object.keys(actual).sort();
    return same(keys, Object.keys(expected).sort()) && keys.every((key) => same(actual[key], expected[key]));
  }
  return Object.is(actual, expected);
}

export const assert = {
  ok(value, message) {
    if (!value) throw new Error(message ?? `expected a true value, got ${show(value)}`);
  },
  equal(actual, expected, message) {
    if (!same(actual, expected)) {
      throw new Error(`${message ? message + ': ' : ''}expected ${show(expected)}, got ${show(actual)}`);
    }
  },
  notEqual(actual, expected, message) {
    if (same(actual, expected)) throw new Error(`${message ? message + ': ' : ''}did not expect ${show(actual)}`);
  },
  /** The function must throw. Returns what it threw. */
  throws(body, message) {
    try {
      body();
    } catch (error) {
      return error;
    }
    throw new Error(message ?? 'expected it to throw');
  },
  /** The promise, or the async function's promise, must reject. Resolves to the rejection. */
  async rejects(body, message) {
    try {
      await (typeof body === 'function' ? body() : body);
    } catch (error) {
      return error;
    }
    throw new Error(message ?? 'expected it to reject');
  },
};

/** Reads a vector file from test/vectors. */
export async function readVector(name) {
  const url = new URL('../vectors/' + name, import.meta.url);
  if (isNode) return JSON.parse(await (await import('node:fs/promises')).readFile(url, 'utf8'));
  const reply = await fetch(url);
  if (!reply.ok) throw new Error(`could not read ${name}: ${reply.status}`);
  return reply.json();
}

function b64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** The JSON Web Key for a test key from keys.json: its private scalar and its public point. */
export function jwkOf(key) {
  const point = fromHex(key.publicPointHex);
  return {
    kty: 'EC',
    crv: 'P-256',
    d: b64url(fromHex(key.privateScalarHex)),
    x: b64url(point.subarray(1, 33)),
    y: b64url(point.subarray(33)),
  };
}

/** A transport that records what it is asked to send and gives back the answers it was made with. */
export class RecordingTransport {
  constructor(answers) {
    this.answers = [...answers];
    this.sent = [];
  }

  async send(method, target, headers, body) {
    this.sent.push({ method, target, headers: { ...headers }, body });
    if (this.answers.length === 0) throw new Error('the test gave no more answers');
    return this.answers.shift();
  }
}

/** A clock a test can move. */
export class Clock {
  constructor(now = 1790000000) {
    this.now = now;
    this.read = () => this.now;
  }
}
