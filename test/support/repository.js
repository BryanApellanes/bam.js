// Scripted key repositories and a clock the tests move, for the key history reader's tests: the vector documents, and
// fetch functions that stand in for the repository and the home domain.
import { KeyHistoryReader, RepositoryLevel, b64Decode, utf8 } from '../../src/index.js';
import { readVector } from './harness.js';

export const vectors = await readVector('key-history.json');
export const ACCOUNT = vectors.accountId;
export const BASE = 'https://dev.keys.example/';
export const HOME = 'https://dev.whoiam.example/';
export const START = Date.UTC(2026, 11, 19);
export const SECOND = 1000;
export const MINUTE = 60 * SECOND;
export const HOUR = 60 * MINUTE;

export const documentAt = (headSeq) => vectors.documents.find((item) => item.headSeq === headSeq).documentJson;
export const forked = () => vectors.forkedDocument.documentJson;
export const devLevel = () => new RepositoryLevel({ level: 'dev', baseUri: BASE });
export const homeLevel = () => new RepositoryLevel({ level: 'dev', baseUri: HOME });
/** Whether a request went to the home domain rather than the repository. */
export const toHome = (url) => url.startsWith(HOME);

/** The refused "another account" document with its account id set to its own genesis key's, which makes it valid. */
export function otherAccountDocument() {
  const document = JSON.parse(vectors.refusedDocuments.find((item) => item.name.startsWith('another account')).documentJson);
  document.accountId = document.keys[0].fingerprint;
  return JSON.stringify(document);
}

export function envelopeBytes(json) {
  return JSON.parse(json).envelopes.reduce((sum, text) => sum + b64Decode(text).length, 0);
}

// Answers: each makes a fresh Response, so a scripted answer can repeat.
export const json = (body, etag = null) => () => new Response(body, { status: 200, headers: etag ? { 'content-type': 'application/json', etag } : { 'content-type': 'application/json' } });
export const bytes = (body) => () => new Response(body, { status: 200 });
export const status = (code, headers = {}) => () => new Response(null, { status: code, headers });
export const unreachable = () => null;

/** A body that sends eight bytes and then never finishes (stall) or breaks off as a dropped connection does. */
export const broken = (stall) => () => new Response(new ReadableStream({
  start(controller) {
    controller.enqueue(utf8('{{{{{{{{'));
  },
  pull(controller) {
    if (stall) return new Promise(() => {});
    controller.error(new TypeError('The connection was reset.'));
    return undefined;
  },
}), { status: 200 });

function record(seen, url, init) {
  seen.push({ url, ifNoneMatch: init.headers['If-None-Match'] ?? null, init });
}

/** Answers each request with the next scripted answer (the last one repeats) and records what was asked. */
export function scripted(...answers) {
  const seen = [];
  let last = null;
  const fetch = async (url, init) => {
    record(seen, url, init);
    last = answers.length > 0 ? answers.shift() : last;
    const response = last?.();
    if (!response) throw new TypeError('fetch failed: the repository is unreachable.');
    return response;
  };
  return { fetch, seen };
}

/** Answers each request with route(url, init)'s answer (null for an unreachable host), and records what was asked. */
export function routed(route) {
  const seen = [];
  const fetch = async (url, init) => {
    record(seen, url, init);
    const response = route(url, init)?.();
    if (!response) throw new TypeError('fetch failed: the host is unreachable.');
    return response;
  };
  return { fetch, seen };
}

/** A repository whose answers the test releases one by one, in any order, so lookups can overlap. */
export function gated() {
  const pending = [];
  const fetch = (url, init) => new Promise((resolve) => pending.push({ url, init, resolve }));
  return { fetch, pending, answer: (index, make) => pending[index].resolve(make()) };
}

/**
 * Two clocks the tests move by hand, in milliseconds: `now` is the wall clock (`read`), `forward` the clock that only
 * moves forward (`readForward`). Moving `now` alone is setting the system clock, or a machine sleeping while a
 * monotonic clock stops; `advance(ms)` moves both, as time passing does. A test that moves `forward` back stands in for
 * a monotonic clock that misbehaves (bam.protocol#280).
 */
export function clock() {
  const time = { now: START, forward: 0 };
  time.read = () => time.now;
  time.readForward = () => time.forward;
  time.advance = (ms) => {
    time.now += ms;
    time.forward += ms;
  };
  return time;
}

export function reader(fetch, time = clock(), options = {}, more = {}) {
  return new KeyHistoryReader({ level: devLevel(), options, fetch, clock: time.read, monotonicClock: time.readForward, ...more });
}

export function readerWithHome(fetch, time = clock(), options = {}, more = {}) {
  return reader(fetch, time, options, { homeDomain: homeLevel(), ...more });
}

/** A logger that keeps the warnings it gets. */
export function warnings() {
  const messages = [];
  return { messages, logger: { warn: (message) => messages.push(message) } };
}

/** Lets pending promise callbacks and timers run. */
export const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

/** A gate a test opens by hand; `entered` resolves when something first waits on it. */
export function gate() {
  let open;
  let entered;
  const opened = new Promise((resolve) => {
    open = resolve;
  });
  const reached = new Promise((resolve) => {
    entered = resolve;
  });
  return { open, reached, wait: () => { entered(); return opened; } };
}

/** The promise's value, or a rejection when it takes longer than `ms`. */
export function within(promise, ms, what) {
  let timer;
  const late = new Promise((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} didn't finish within ${ms} ms.`)), ms);
  });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
}
