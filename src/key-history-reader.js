// Reads an account's key chain from its level's key repository (bam.protocol's spec/key-history.md, "Reading"),
// mirroring bam.protocol's C# HttpAccountChainSource. The repository is a mirror, never trusted: a chain is returned
// only after its envelopes verify from genesis at the reader's level and the document agrees with them, and a chain
// never replaces one the reader already verified unless it extends it.
import { verifyAccountKeyChain } from './account-key-chain.js';
import { decodeKeyHistory, keyHistoryAgrees, projectKeyHistory } from './key-history.js';

/** Why a reader refused a document the repository sent. */
export const LookupRefusal = Object.freeze({
  TooLarge: 'TooLarge',
  Malformed: 'Malformed',
  WrongLevel: 'WrongLevel',
  WrongAccount: 'WrongAccount',
  Unverified: 'Unverified',
  ProjectionDisagrees: 'ProjectionDisagrees',
  Rewound: 'Rewound',
});

/** The longest fetch timeout allowed: one hour, in milliseconds. */
export const MAXIMUM_FETCH_TIMEOUT = 3600000;

const DEFAULTS = Object.freeze({
  cacheFor: 300000,
  maximumDocumentBytes: 4 * 1024 * 1024,
  maximumEntries: 1024,
  maximumCachedAccounts: 10000,
  maximumCachedBytes: 64 * 1024 * 1024,
  fetchTimeout: 10000,
});

/**
 * A reader's limits, times in milliseconds:
 * - `cacheFor` (5 minutes): how long a verified chain is used without asking again, when it reaches the seq asked for;
 * - `maximumDocumentBytes` (4 MiB): the largest response read;
 * - `maximumEntries` (1024): the most envelopes a chain may have;
 * - `maximumCachedAccounts` (10 000) and `maximumCachedBytes` (64 MiB of envelopes): the cache's bounds; the entry
 *   fetched longest ago goes first;
 * - `fetchTimeout` (10 seconds): how long one fetch may take, body included, before the repository counts as
 *   unreachable.
 */
export class KeyHistoryReaderOptions {
  constructor(options = {}) {
    for (const [name, value] of Object.entries(DEFAULTS)) this[name] = options[name] ?? value;
    Object.freeze(this);
  }

  /** The smallest maximumCachedBytes allowed: the most envelope bytes a document can carry, as base64. */
  get smallestCachedBytes() {
    return Math.floor((this.maximumDocumentBytes * 3) / 4);
  }

  /** Why these options can't be used, or null when they can. */
  problem() {
    const whole = (value) => Number.isSafeInteger(value);
    if (typeof this.cacheFor !== 'number' || !(this.cacheFor >= 0)) return 'cacheFor must not be negative.';
    if (!whole(this.maximumDocumentBytes) || this.maximumDocumentBytes < 1) return 'maximumDocumentBytes must be positive.';
    if (!whole(this.maximumEntries) || this.maximumEntries < 1) return 'maximumEntries must be positive.';
    if (!whole(this.maximumCachedAccounts) || this.maximumCachedAccounts < 1) return 'maximumCachedAccounts must be positive.';
    if (!whole(this.maximumCachedBytes) || this.maximumCachedBytes < this.smallestCachedBytes) {
      return 'maximumCachedBytes must be at least three quarters of maximumDocumentBytes, so every chain the reader accepts can be cached.';
    }
    if (typeof this.fetchTimeout !== 'number' || !(this.fetchTimeout > 0) || this.fetchTimeout > MAXIMUM_FETCH_TIMEOUT) {
      return 'fetchTimeout must be positive and at most an hour.';
    }
    return null;
  }
}

/**
 * Looks up accounts' key chains in one level's repository.
 *
 * `new KeyHistoryReader({ level, options, fetch, clock })`: `level` is a {@link RepositoryLevel}, `options` a
 * {@link KeyHistoryReaderOptions} or the plain object to make one from, `fetch` the function to fetch with (the
 * global fetch by default) and `clock` a function giving the time in milliseconds (Date.now by default). A level or
 * options that can't be used throw a TypeError.
 *
 * Reads are public: no actor, no token, no request proof. Redirects are never followed, and no cookies or referrer
 * are sent. In a browser the repository must allow the page's origin, allow the If-None-Match request header and expose
 * the ETag response header (CORS); a read the browser blocks is treated as an unreachable repository, so the reader falls
 * back to a cached chain that reaches the seq, or answers unavailable.
 */
export class KeyHistoryReader {
  #level;
  #options;
  #fetch;
  #clock;
  #cache = new Map();
  #cachedBytes = 0;

  constructor({ level, options = {}, fetch: fetchFunction, clock } = {}) {
    const limits = options instanceof KeyHistoryReaderOptions ? options : new KeyHistoryReaderOptions(options);
    const problem = (typeof level?.problem === 'function' ? level.problem() : 'level is a RepositoryLevel.') ?? limits.problem();
    if (problem) throw new TypeError(problem);
    this.#level = level;
    this.#options = limits;
    this.#fetch = fetchFunction ?? ((...parameters) => globalThis.fetch(...parameters));
    this.#clock = clock ?? (() => Date.now());
  }

  /** The level this reader trusts. */
  get level() {
    return this.#level;
  }

  /**
   * Looks an account's chain up. Resolves to one of:
   * - { kind: 'found', chain, state, fromCache }: a chain that verified (its envelopes, genesis first) and its
   *   {@link AccountKeyState}. It may fall short of minimumHeadSeq when the repository's head is behind;
   * - { kind: 'notFound' }: the repository has no chain for the account;
   * - { kind: 'refused', code, message }: the repository sent something the reader won't use; code is a
   *   {@link LookupRefusal}, and for Unverified `chainRefusal` holds the chain's { code, seq };
   * - { kind: 'unavailable', message }: the repository couldn't be reached, timed out, broke off or answered with
   *   another status, and no cached chain reaches minimumHeadSeq. Read it as unverified, never as valid.
   *
   * `minimumHeadSeq` is the lowest head seq the caller can use, usually a certificate's chainRef seq. `signal` aborts
   * the lookup: the promise then rejects with the signal's reason. Rejects with a TypeError for an account id that
   * isn't 64 lowercase hex digits, before anything is sent.
   */
  async lookup(accountId, minimumHeadSeq = 0, signal = undefined) {
    const address = this.#level.documentUri(accountId);
    signal?.throwIfAborted();
    const now = this.#clock();
    const cached = this.#cache.get(accountId) ?? null;
    // A clock that moved back since the fetch makes the entry stale, not fresh for longer.
    if (cached && cached.state.headSeq >= minimumHeadSeq && now >= cached.fetchedAt && now - cached.fetchedAt < this.#options.cacheFor) {
      return found(cached.chain, cached.state, true);
    }
    const headers = { Accept: 'application/json' };
    if (cached?.etag) headers['If-None-Match'] = cached.etag;
    let reply;
    try {
      reply = await this.#exchange(address, headers, signal);
    } catch (error) {
      if (signal?.aborted) throw signal.reason;
      const why = error?.name === 'TimeoutError' ? `didn't answer within ${this.#options.fetchTimeout} ms` : `couldn't be reached: ${error?.message ?? error}`;
      return this.#fallback(accountId, minimumHeadSeq, `The repository at ${this.#level.baseUri} ${why}.`);
    }
    if (reply.tooLarge) return refused(LookupRefusal.TooLarge, `The document is over ${this.#options.maximumDocumentBytes} bytes.`);
    if (reply.status === 304 && cached) return this.#settle(accountId, found(cached.chain, cached.state, true), cached.etag, now);
    // The cached chain stays as the rewind anchor: an honest repository keeps every chain it accepted.
    if (reply.status === 404) return { kind: 'notFound' };
    if (reply.status !== 200) return this.#fallback(accountId, minimumHeadSeq, `The repository answered ${reply.status} for ${address}.`);
    const checked = await this.#check(accountId, reply.body);
    // Settled after the last await, against the entry cached now.
    return checked.kind === 'found' ? this.#settle(accountId, checked, reply.etag, now) : checked;
  }

  // One GET, body included, within the fetch timeout. Resolves to { status, etag, body } or { tooLarge }; rejects for
  // anything the repository didn't answer, with a TimeoutError when the timeout ran out.
  async #exchange(address, headers, signal) {
    const controller = new AbortController();
    const timeout = new Error(`The repository didn't answer within ${this.#options.fetchTimeout} ms.`);
    timeout.name = 'TimeoutError';
    let reader = null;
    let timer;
    let onAbort;
    // The reader's own timeout and the caller's signal both end the fetch, and both are raced, so a fetch or a body
    // that ignores the signal can't hold the lookup up. The caller's abort is told apart from the timeout above.
    const ended = new Promise((resolve, reject) => {
      const end = (reason) => {
        reject(reason);
        controller.abort(reason);
        if (reader !== null) Promise.resolve().then(() => reader.cancel(reason)).catch(() => {});
      };
      timer = setTimeout(() => end(timeout), this.#options.fetchTimeout);
      onAbort = () => end(signal.reason);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
    ended.catch(() => {});
    const exchange = (async () => {
      const response = await this.#fetch(address, {
        method: 'GET', headers, redirect: 'manual', credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store', signal: controller.signal,
      });
      const status = response.status;
      const etag = response.headers?.get?.('etag') ?? null;
      if (status !== 200) {
        response.body?.cancel?.().catch?.(() => {});
        return { status, etag, body: null };
      }
      const declared = Number(response.headers?.get?.('content-length'));
      if (Number.isFinite(declared) && declared > this.#options.maximumDocumentBytes) {
        response.body?.cancel?.().catch?.(() => {});
        return { tooLarge: true };
      }
      const body = await this.#readCapped(response, (opened) => {
        reader = opened;
      });
      return body === null ? { tooLarge: true } : { status, etag, body };
    })();
    try {
      return await Promise.race([exchange, ended]);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    }
  }

  // The body, or null as soon as it passes maximumDocumentBytes.
  async #readCapped(response, opened) {
    if (!response.body) return new Uint8Array(0);
    const reader = response.body.getReader();
    opened(reader);
    const chunks = [];
    let length = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (length + value.length > this.#options.maximumDocumentBytes) {
        reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
      length += value.length;
    }
    const whole = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      whole.set(chunk, offset);
      offset += chunk.length;
    }
    return whole;
  }

  // Steps 2 to 7: the document reads, names this level and account, verifies from genesis and agrees with itself.
  async #check(accountId, body) {
    const decoded = decodeKeyHistory(body, this.#options.maximumEntries);
    if (decoded.error) return refused(LookupRefusal.Malformed, decoded.error);
    const document = decoded.document;
    if (document.level !== this.#level.level) {
      return refused(LookupRefusal.WrongLevel, `The document is for the ${document.level} level, not ${this.#level.level}.`);
    }
    if (document.accountId !== accountId) return refused(LookupRefusal.WrongAccount, 'The document is for another account.');
    const verification = await verifyAccountKeyChain(document.envelopes, { level: this.#level.level, maximumEntries: this.#options.maximumEntries });
    if (!verification.verified) {
      return {
        ...refused(LookupRefusal.Unverified, `The chain was refused at seq ${verification.seq}: ${verification.code}. ${verification.message}`),
        chainRefusal: { code: verification.code, seq: verification.seq },
      };
    }
    const state = verification.state;
    if (state.accountId !== accountId) return refused(LookupRefusal.WrongAccount, "The chain's genesis key is another account's.");
    if (!keyHistoryAgrees(document, await projectKeyHistory(document.envelopes, state))) {
      return refused(LookupRefusal.ProjectionDisagrees, "The document's head or key lines disagree with its envelopes.");
    }
    return found(Object.freeze([...document.envelopes]), state, false);
  }

  // Step 8, against the entry cached now rather than the one the lookup started with, so overlapping lookups can't
  // rewind it. A chain that extends the cached one (or the same chain, on a 304) replaces it; a chain the cached one
  // extends is answered with the cached one, which stays; a chain that differs at or below either head is Rewound.
  #settle(accountId, result, etag, now) {
    const current = this.#cache.get(accountId) ?? null;
    if (current === null || result.state.hashAt(current.state.headSeq) === current.state.headHash) {
      this.#store(accountId, current, { chain: result.chain, state: result.state, etag: etag ?? null, fetchedAt: now, bytes: bytesOf(result.chain) });
      return result;
    }
    if (current.state.hashAt(result.state.headSeq) === result.state.headHash) return found(current.chain, current.state, true);
    return refused(LookupRefusal.Rewound, `The chain doesn't extend the one already verified at seq ${current.state.headSeq}.`);
  }

  // Answers from the chain cached now (an overlapping lookup may have extended it) when it reaches the seq.
  #fallback(accountId, minimumHeadSeq, message) {
    const current = this.#cache.get(accountId);
    return current && current.state.headSeq >= minimumHeadSeq ? found(current.chain, current.state, true) : { kind: 'unavailable', message };
  }

  // Stores an entry, evicting the entries fetched longest ago until both limits hold. An entry bigger than the byte
  // budget isn't stored, and the entry it would replace stays, so the account keeps its anchor.
  #store(accountId, replacing, entry) {
    if (entry.bytes > this.#options.maximumCachedBytes) return;
    if (replacing !== null) {
      this.#cache.delete(accountId);
      this.#cachedBytes -= replacing.bytes;
    }
    while (this.#cache.size > 0
      && (this.#cache.size >= this.#options.maximumCachedAccounts || this.#cachedBytes + entry.bytes > this.#options.maximumCachedBytes)) {
      let oldest = null;
      for (const [key, value] of this.#cache) if (oldest === null || value.fetchedAt < oldest[1].fetchedAt) oldest = [key, value];
      this.#cache.delete(oldest[0]);
      this.#cachedBytes -= oldest[1].bytes;
    }
    this.#cache.set(accountId, entry);
    this.#cachedBytes += entry.bytes;
  }
}

function found(chain, state, fromCache) {
  return { kind: 'found', chain, state, fromCache };
}

function refused(code, message) {
  return { kind: 'refused', code, message };
}

function bytesOf(chain) {
  return chain.reduce((sum, envelope) => sum + envelope.length, 0);
}
