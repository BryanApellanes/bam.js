// Reads an account's key chain from its level's key repository (bam.protocol's spec/key-history.md, "Reading"),
// mirroring bam.protocol's C# HttpAccountChainSource. The repository is a mirror, never trusted: a chain is returned
// only after its envelopes verify from genesis at the reader's level and the document agrees with them, and every
// verified chain is judged against the one the reader already holds as a domain judges a push
// (spec/account-key-chain.md, "Pushing a chain"; bam.protocol#252, #273), so only a chain that extends it, or that a
// recovery passkey's settle decides for, replaces it.
//
// It also bounds how often a caller can make it ask (bam.protocol#260): lookups for one account share one request
// while it is in flight, and the repository's answer is replayed for a while. And it bounds how old a cached chain
// may be when it stands in for a repository that can't answer, asking the account's home domain first when it has one
// (bam.protocol#249).
import { AccountKeyChainPush, AccountKeyPushResult } from './account-key-push.js';
import { verifyAccountKeyChain } from './account-key-chain.js';
import { decodeKeyHistory, keyHistoryAgrees, projectKeyHistory } from './key-history.js';
import { RelyingPartyPolicy } from './webauthn.js';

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

/** The longest refetchAfter or notFoundFor allowed: one hour, in milliseconds. */
export const MAXIMUM_REPLAY_INTERVAL = 3600000;

const MAXIMUM_SETTLE_ATTEMPTS = 4;
const UNDECIDED = 'Undecided';
// An entity tag as RFC 9110 spells it; anything else from the repository isn't kept or sent back.
const ETAG = /^(W\/)?"[\x21\x23-\x7e\x80-\xff]*"$/;

const DEFAULTS = Object.freeze({
  cacheFor: 300000,
  maximumDocumentBytes: 4 * 1024 * 1024,
  maximumEntries: 1024,
  maximumCachedAccounts: 10000,
  maximumCachedBytes: 64 * 1024 * 1024,
  fetchTimeout: 10000,
  refetchAfter: 15000,
  notFoundFor: 60000,
  maximumStaleFor: 86400000,
  relyingParties: null,
});

/**
 * A reader's limits, times in milliseconds:
 * - `cacheFor` (5 minutes): how long a verified chain is used without asking again, when it reaches the seq asked for.
 *   A removal is seen within this long;
 * - `maximumDocumentBytes` (4 MiB): the largest response read;
 * - `maximumEntries` (1024): the most envelopes a chain may have;
 * - `maximumCachedAccounts` (10 000) and `maximumCachedBytes` (64 MiB of envelopes): the cache's bounds; the entry
 *   fetched longest ago goes first. maximumCachedBytes is at least three quarters of maximumDocumentBytes, so every
 *   chain accepted can be cached;
 * - `fetchTimeout` (10 seconds): how long one fetch may take, body included, before the repository counts as
 *   unreachable. At most an hour;
 * - `refetchAfter` (15 seconds): how long after asking the repository about an account the reader answers again
 *   without asking, when the cached chain doesn't settle the lookup on its own: a lookup for a seq past the head the
 *   repository just served gets that head, and one after an error or a refused document gets the same answer. After a
 *   chain answer, a cached chain that reaches the seq is never replayed past cacheFor. After an error, a cached chain
 *   that reaches the seq is served for up to this long without asking, even past cacheFor, so a repository error can
 *   delay seeing a removal by up to this long. It keeps a caller who names a seq past the head from forcing one fetch
 *   per lookup (bam.protocol#260); a new entry is seen within this long of being published. At most an hour; zero
 *   turns it off;
 * - `notFoundFor` (1 minute): how long after a 404 the reader answers notFound for that account without asking again,
 *   so unknown account ids can't force one fetch per lookup; an account created meanwhile is found within this long.
 *   At most an hour; zero turns it off;
 * - `maximumStaleFor` (1 day): the oldest a cached chain may be and still answer a lookup (bam.protocol#249). When the
 *   repository is down, or a source answers with an older chain than the cached one, a cached chain older than this
 *   makes the lookup unavailable instead, so an outage or a lagging source can't keep a removed device verifying for
 *   longer than this. The age counts from when the repository or the home domain last confirmed the chain, as every
 *   age does (see {@link KeyHistoryReader}): setting the clock back can't make a chain younger (bam.protocol#283). null removes the bound, keeping a stale chain for as long as the outage lasts; a verifier
 *   open to the public should keep one. It must not be shorter than cacheFor;
 * - `relyingParties` (none): the {@link RelyingPartyPolicy} whose passkeys may sign entries at this level
 *   (bam.protocol#251), such as a recovery passkey's settle (bam.protocol#252). null means RelyingPartyPolicy.NONE: a
 *   chain carrying any passkey-signed entry is refused as Unverified, so a settled fork can't be read. A policy for
 *   another level than the reader's makes the reader's constructor throw.
 */
export class KeyHistoryReaderOptions {
  constructor(options = {}) {
    for (const [name, value] of Object.entries(DEFAULTS)) {
      const given = options[name];
      // null is a value of its own for maximumStaleFor: no bound.
      this[name] = name === 'maximumStaleFor' ? (given === undefined ? value : given) : (given ?? value);
    }
    Object.freeze(this);
  }

  /** The smallest maximumCachedBytes allowed: the most envelope bytes a document can carry, as base64. */
  get smallestCachedBytes() {
    return Math.floor((this.maximumDocumentBytes * 3) / 4);
  }

  /** Why these options can't be used, or null when they can. */
  problem() {
    const whole = (value) => Number.isSafeInteger(value);
    const interval = (value) => typeof value === 'number' && value >= 0 && value <= MAXIMUM_REPLAY_INTERVAL;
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
    if (!interval(this.refetchAfter)) return 'refetchAfter must not be negative and at most an hour.';
    if (!interval(this.notFoundFor)) return 'notFoundFor must not be negative and at most an hour.';
    if (this.relyingParties !== null && !(this.relyingParties instanceof RelyingPartyPolicy)) {
      return 'relyingParties must be a RelyingPartyPolicy, or null for none.';
    }
    if (this.maximumStaleFor !== null) {
      if (typeof this.maximumStaleFor !== 'number' || !(this.maximumStaleFor > 0)) return 'maximumStaleFor must be positive, or null for no bound.';
      if (this.cacheFor > this.maximumStaleFor) {
        return 'cacheFor must not be longer than maximumStaleFor, or the cache would answer with chains older than the staleness limit without asking.';
      }
    }
    return null;
  }
}

/**
 * Looks up accounts' key chains in one level's repository.
 *
 * `new KeyHistoryReader({ level, options, fetch, clock, homeDomain, logger, push })`: `level` is a {@link RepositoryLevel},
 * `options` a {@link KeyHistoryReaderOptions} or the plain object to make one from, `fetch` the function to fetch with
 * (the global fetch by default) and `clock` a function giving the wall-clock time in milliseconds (Date.now by
 * default). `monotonicClock` gives the time in milliseconds on a clock that only moves forward (performance.now by
 * default). Every age (cacheFor, maximumStaleFor, refetchAfter and notFoundFor) is the larger of the time elapsed on
 * the two clocks, counting from readings of both taken together; a wall clock that reads earlier than it did counts as
 * no time elapsed (bam.protocol#283). So setting the system clock back neither stretches nor ends any of them,
 * including after the clock catches up, and a monotonic clock that stops while the machine sleeps can't hold a chain
 * past its limit either. Setting it forward only makes the reader ask sooner. A `monotonicClock` that reads earlier
 * than it did, which performance.now never does, leaves the age unknown: nothing is fresh or within a limit, and the
 * reader asks again (bam.protocol#280).
 * `homeDomain` is the account server's copy (the home domain, whoiam.is), a RepositoryLevel at the same level and
 * another address, serving documents at `keys/{accountId}` like the repository; it is asked only when the repository
 * can't be reached, times out or answers with an error. `logger` is an object with `warn(message)` that gets the
 * warnings below; console.warn by default. `push` judges a fetched chain against the cached one, an object with
 * `judge(accepted, pushed)` like {@link AccountKeyChainPush}; by default one with this reader's level, maximumEntries and
 * relyingParties. Pass another only to observe or stall the judgement (tests do), never to judge differently. A level,
 * home domain, logger, push or options that can't be used, or a relying-party policy for another level, throw a TypeError.
 *
 * A lookup that needs seq n (a certificate's chainRef) uses the cached chain when it reaches n and is younger than
 * cacheFor; otherwise it asks the repository with the cached ETag. When the repository can't be reached, times out,
 * breaks off or answers with another status (redirects included), the reader asks the home domain when it has one,
 * under the same checks and against the same cache. When neither answers, the chain cached now is used if it reaches n
 * and the repository or the home domain confirmed it within maximumStaleFor (it can't see a later removal); otherwise
 * the answer is unavailable. The home domain's 404 counts as unavailable (only the repository is asked to hold every
 * account), its refusals stand except Malformed and TooLarge, which count as the home domain being down and are logged
 * as a warning (bam.protocol#268), and its ETags are never kept or sent.
 *
 * A caller can't make the reader ask once per lookup (bam.protocol#260). Lookups for one account share one request
 * while it is in flight. After the repository answers, the reader answers that account again without asking for
 * refetchAfter, even for a seq past the head it was just served, and for notFoundFor after a 404. These bounds are per
 * account: a host that exposes lookups to anonymous callers still rate-limits them, since every new account id costs
 * one fetch.
 *
 * The cached chain is also the anchor against rewinding. Every verified chain is judged against it as a domain judges
 * a push ({@link AccountKeyChainPush}): a chain that extends it, or settles a fork with a recovery passkey listed
 * before the fork, replaces it; a shorter chain is answered with the cached one; any other chain that differs at or
 * below the cached head (a fork nothing settles, or a removed device rewriting history) is refused as Rewound. A 404
 * keeps the anchor. It lasts only as long as the cache entry. The cached chain is verified again before each judgement;
 * one that stopped verifying (the relying-party policy changed) is cut back to the entries that still do, with a
 * warning.
 *
 * Reads are public: no actor, no token, no request proof. Redirects are never followed, and no cookies or referrer
 * are sent. In a browser the repository must allow the page's origin, allow the If-None-Match request header and expose
 * the ETag response header (CORS); a read the browser blocks is treated as an unreachable repository.
 */
export class KeyHistoryReader {
  #level;
  #homeDomain;
  #options;
  #fetch;
  #clock;
  #monotonicClock;
  #logger;
  #verifierOptions;
  #push;
  #cache = new Map();
  #cachedBytes = 0;
  #inFlight = new Map();
  #asked = new Map();

  constructor({ level, options = {}, fetch: fetchFunction, clock, monotonicClock, homeDomain = null, logger, push } = {}) {
    const limits = options instanceof KeyHistoryReaderOptions ? options : new KeyHistoryReaderOptions(options);
    const problem = (isLevel(level) ? level.problem() : 'level is a RepositoryLevel.')
      ?? homeProblem(level, homeDomain)
      ?? limits.problem()
      ?? policyProblem(level, limits.relyingParties)
      ?? (logger === undefined || typeof logger?.warn === 'function' ? null : 'logger must have a warn(message) function.')
      ?? (push === undefined || typeof push?.judge === 'function' ? null : 'push must have a judge(accepted, pushed) function.');
    if (problem) throw new TypeError(problem);
    this.#level = level;
    this.#homeDomain = homeDomain;
    this.#options = limits;
    this.#fetch = fetchFunction ?? ((...parameters) => globalThis.fetch(...parameters));
    this.#clock = clock ?? (() => Date.now());
    this.#monotonicClock = monotonicClock ?? (() => performance.now());
    this.#logger = logger ?? { warn: (message) => console.warn(message) };
    this.#verifierOptions = Object.freeze({
      level: level.level, maximumEntries: limits.maximumEntries, relyingParties: limits.relyingParties ?? RelyingPartyPolicy.NONE,
    });
    this.#push = push ?? new AccountKeyChainPush(this.#verifierOptions);
  }

  /** The level this reader trusts. */
  get level() {
    return this.#level;
  }

  /** The home domain asked when the repository is down, or null. */
  get homeDomain() {
    return this.#homeDomain;
  }

  // Now, on both clocks.
  #now() {
    return { forward: this.#monotonicClock(), wall: this.#clock() };
  }

  /**
   * Looks an account's chain up. Resolves to one of:
   * - { kind: 'found', chain, state, fromCache, fetchedAt }: a chain that verified (its envelopes, genesis first) and
   *   its {@link AccountKeyState}. It may fall short of minimumHeadSeq when the repository's head is behind. fromCache
   *   is true when it came from the cache rather than this fetch. fetchedAt is when the repository or the home domain
   *   last confirmed the chain, on the reader's wall clock (`clock`), for messages and logs; no age is measured from it
   *   (bam.protocol#283): a fetch that served it or a 304 renews it; a cache hit, a
   *   fallback or an older chain served instead keeps it;
   * - { kind: 'notFound' }: the repository has no chain for the account;
   * - { kind: 'refused', code, message }: the repository sent something the reader won't use; code is a
   *   {@link LookupRefusal}, and for Unverified `chainRefusal` holds the chain's { code, seq };
   * - { kind: 'unavailable', message }: the repository (and the home domain, when there is one) couldn't be reached,
   *   timed out, broke off or answered with another status, and no cached chain confirmed within maximumStaleFor
   *   reaches minimumHeadSeq. Read it as unverified, never as valid.
   *
   * `minimumHeadSeq` is the lowest head seq the caller can use, usually a certificate's chainRef seq. `signal` aborts
   * this lookup: the promise then rejects with the signal's reason. A fetch other lookups share goes on for them; it is
   * stopped only when every lookup waiting on it has aborted. Rejects with a TypeError for an account id that isn't 64
   * lowercase hex digits, before anything is sent. Never rejects for what the repository sends or for a network
   * failure; anything unexpected while a fetch is settled reaches every lookup sharing it.
   */
  async lookup(accountId, minimumHeadSeq = 0, signal = undefined) {
    const address = this.#level.documentUri(accountId);
    signal?.throwIfAborted();
    const now = this.#now();
    const cached = this.#cache.get(accountId) ?? null;
    // Setting the clock back can't keep the entry fresh for longer (bam.protocol#283).
    if (cached && cached.state.headSeq >= minimumHeadSeq && within(now, cached.confirmed, this.#options.cacheFor)) {
      return foundIn(cached);
    }
    let shared = this.#inFlight.get(accountId);
    if (shared === undefined) {
      const replayed = this.#replay(accountId, cached, minimumHeadSeq, now);
      if (replayed !== null) return replayed;
      shared = this.#start(accountId, address, cached);
    }
    const outcome = await this.#join(shared, signal);
    if (outcome.kind === 'unavailable') return this.#fallback(accountId, minimumHeadSeq, outcome.message);
    // Every lookup that joined the fetch gets its own found result, as a cache hit does; every other answer is frozen
    // where it is made (bam.js#49).
    return outcome.kind === 'found' ? found(outcome.chain, outcome.state, outcome.fromCache, outcome.fetchedAt) : outcome;
  }

  // Starts the one fetch the lookups for an account share. When it ends, its answer is remembered and the in-flight
  // slot cleared in one step, so a lookup that arrives afterwards replays the answer instead of fetching again. A
  // failure clears the slot without remembering anything and reaches every waiting lookup. A fetch every waiter
  // abandoned has already left the slot, and remembers nothing.
  #start(accountId, address, cached) {
    const controller = new AbortController();
    const shared = { accountId, controller, waiters: 0, promise: null };
    this.#inFlight.set(accountId, shared);
    shared.promise = (async () => {
      let fetched;
      let asked;
      try {
        fetched = await this.#ask(accountId, address, cached, controller.signal);
        const outcome = fetched.lookup;
        // The answer's time is read here, so an injected clock that throws is a failed fetch: the slot is cleared and the
        // next lookup asks again, rather than every later lookup rejecting with the same error (bam.py#39).
        asked = { at: this.#now(), miss: outcome.kind === 'found' ? null : outcome, behind: fetched.behind };
      } catch (error) {
        if (this.#inFlight.get(accountId) === shared) this.#inFlight.delete(accountId);
        throw error;
      }
      if (this.#inFlight.get(accountId) === shared) {
        this.#remember(accountId, asked);
        this.#inFlight.delete(accountId);
      }
      return fetched.lookup;
    })();
    shared.promise.catch(() => {});
    return shared;
  }

  // Waits on a shared fetch. A caller's abort ends only its own wait; the last waiter to abort stops the fetch.
  async #join(shared, signal) {
    shared.waiters++;
    if (!signal) return shared.promise;
    let onAbort;
    const aborted = new Promise((resolve, reject) => {
      onAbort = () => {
        reject(signal.reason);
        shared.waiters--;
        if (shared.waiters === 0) {
          if (this.#inFlight.get(shared.accountId) === shared) this.#inFlight.delete(shared.accountId);
          shared.controller.abort(signal.reason);
        }
      };
      signal.addEventListener('abort', onAbort, { once: true });
    });
    try {
      return await Promise.race([shared.promise, aborted]);
    } finally {
      signal.removeEventListener('abort', onAbort);
    }
  }

  // Asks the repository once and, when it is down and there is a home domain, the home domain once. An answer from
  // neither comes back as unavailable whatever is cached; each lookup then falls back for the seq it asked for. A
  // refusal from the home domain stands (it fails closed); its 404 doesn't, since only the repository is asked to hold
  // every account; nor does a home document that doesn't read or is too large, which says nothing about the account
  // (bam.protocol#268): both are the same as the home domain being down, and the second is logged as a warning. Either
  // source's older chain is answered with the cached one only within maximumStaleFor (#unconfirmed).
  async #ask(accountId, address, cached, signal) {
    const repository = await this.#fetchFrom(this.#level, accountId, address, cached, signal);
    if (repository.lookup.kind !== 'unavailable' || this.#homeDomain === null) {
      return this.#unconfirmed(repository, `The repository at ${this.#level.baseUri} served an older chain than the one held.`);
    }
    const down = repository.lookup.message;
    const home = this.#homeDomain;
    const answer = await this.#fetchFrom(home, accountId, home.documentUri(accountId), null, signal);
    const lookup = answer.lookup;
    if (lookup.kind === 'notFound') return fetched(unavailable(`${down} The home domain at ${home.baseUri} has no chain for the account.`));
    if (lookup.kind === 'unavailable') return fetched(unavailable(`${down} ${lookup.message}`));
    if (lookup.kind === 'refused' && (lookup.code === LookupRefusal.Malformed || lookup.code === LookupRefusal.TooLarge)) {
      this.#logger.warn(`The home domain at ${home.baseUri} answered 200 for account ${accountId} with a document it can't use (${lookup.code}): ${lookup.message}`);
      return fetched(unavailable(`${down} The home domain at ${home.baseUri} served a document it can't use (${lookup.code}).`));
    }
    return this.#unconfirmed(answer, `${down} The home domain at ${home.baseUri} served an older chain than the one held.`);
  }

  // Holds a source's older chain to the staleness limit. When #settle judged the fetched chain Behind and answered with
  // the cached chain, nothing confirmed the cached chain: a prefix says nothing about removals past its own head. So the
  // cached chain stands in only while it is younger than maximumStaleFor, as it would for a source that couldn't
  // answer; past it the lookup is unavailable. Only a Behind answer is held back: a chain this fetch stored, a 304
  // included, is never held back, however long the fetch took.
  #unconfirmed(outcome, message) {
    const stale = this.#options.maximumStaleFor;
    const lookup = outcome.lookup;
    // A Behind answer without the time its chain was confirmed has an unknown age, so it is held back (bam.js#53).
    if (outcome.behind && lookup.kind === 'found' && stale !== null && !within(this.#now(), outcome.confirmed, stale)) {
      // Each lookup's fallback then applies the same limit to the chain cached at that moment, and says how old it is.
      return fetched(unavailable(message), true);
    }
    return outcome;
  }

  // Asks one source once. `revalidate` is the cached entry whose ETag goes in If-None-Match, or null to send none;
  // only the repository's ETags are kept, so the home domain is never sent one and its own isn't stored.
  async #fetchFrom(source, accountId, address, revalidate, signal) {
    // A shared fetch every waiter has abandoned asks nothing more: not the home domain after the repository failed.
    signal.throwIfAborted();
    const fromRepository = source === this.#level;
    const who = fromRepository ? 'The repository' : 'The home domain';
    const now = this.#now();
    const headers = { Accept: 'application/json' };
    if (revalidate?.etag) headers['If-None-Match'] = revalidate.etag;
    let reply;
    try {
      reply = await this.#exchange(address, headers, signal);
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      const why = error?.name === 'TimeoutError' ? `didn't answer within ${this.#options.fetchTimeout} ms` : `couldn't be reached: ${error?.message ?? error}`;
      return fetched(unavailable(`${who} at ${source.baseUri} ${why}.`));
    }
    if (reply.tooLarge) return fetched(refused(LookupRefusal.TooLarge, `The document is over ${this.#options.maximumDocumentBytes} bytes.`));
    if (reply.status === 304 && revalidate) return this.#settle(accountId, foundIn(revalidate), revalidate.etag, now);
    // The cached chain stays as the rewind anchor: an honest repository keeps every chain it accepted.
    if (reply.status === 404) return fetched(NOT_FOUND);
    if (reply.status !== 200) return fetched(unavailable(`${who} answered ${reply.status} for ${address}.`));
    const checked = await this.#check(accountId, reply.body);
    if (checked.kind === 'found') return this.#settle(accountId, checked, fromRepository ? reply.etag : null, now);
    return fetched(checked);
  }

  // Answers without asking when the repository was asked about this account within the last refetchAfter (notFoundFor
  // after a 404). After a chain, only a lookup for a seq past the cached head is replayed, with the cached chain (which
  // has no entry at that seq, so nothing verifies against it), and only while it was confirmed within maximumStaleFor
  // (bam.protocol#279). A cached chain that reaches the seq only gets here once
  // it is older than cacheFor, and then the lookup asks, so the replay never stretches cacheFor (bam.protocol#261).
  // After a chain judged Behind (a lagging source), a lookup the cached chain reaches is answered from it as
  // #unconfirmed would, without asking again, so a lagging repository costs one request per interval rather than one
  // per lookup (bam.protocol#266); the interval runs from the Behind answer, while the cached chain keeps the time it
  // was last confirmed. After a refusal the same refusal is replayed, and after an error the cached chain is used when
  // it reaches the seq, as #fallback would. The interval is an age like any other (ageOf): setting the clock back
  // neither ends nor stretches the replay (bam.protocol#283). null means ask.
  #replay(accountId, cached, minimumHeadSeq, now) {
    const asked = this.#asked.get(accountId);
    if (asked === undefined) return null;
    const age = ageOf(now, asked.at);
    const interval = asked.miss?.kind === 'notFound' ? this.#options.notFoundFor : this.#options.refetchAfter;
    if (age === null || age >= interval) return null;
    if (asked.miss === null) {
      if (cached !== null && cached.state.headSeq < minimumHeadSeq) {
        // Nothing answered from the cache is older than maximumStaleFor (bam.protocol#279), a seq past the head included.
        if (asked.behind) return this.#confirmedWithin(cached, `An older chain than the one held was served ${Math.round(age)} ms ago.`, now);
        return this.#confirmedWithin(cached, `The repository was asked about the account ${Math.round(age)} ms ago.`, now);
      }
      if (asked.behind) return this.#usable(cached, minimumHeadSeq, `An older chain than the one held was served ${Math.round(age)} ms ago.`, now);
      return null;
    }
    if (asked.miss.kind === 'unavailable') return this.#usable(cached, minimumHeadSeq, asked.miss.message, now);
    return asked.miss;
  }

  // Remembers when the repository was last asked about an account and what it said, dropping answers too old to replay
  // and then the oldest until fewer than maximumCachedAccounts remain, so unknown account ids can't grow it without
  // bound. A Map keeps insertion order, so the first entry is the oldest.
  #remember(accountId, asked) {
    this.#asked.delete(accountId);
    const longest = Math.max(this.#options.notFoundFor, this.#options.refetchAfter);
    if (longest <= 0) return;
    for (const [key, oldest] of this.#asked) {
      const age = ageOf(asked.at, oldest.at);
      if (age !== null && age < longest && this.#asked.size < this.#options.maximumCachedAccounts) break;
      this.#asked.delete(key);
    }
    this.#asked.set(accountId, asked);
  }

  // One GET, body included, within the fetch timeout. Resolves to { status, etag, body } or { tooLarge }; rejects for
  // anything the source didn't answer, with a TimeoutError when the timeout ran out.
  async #exchange(address, headers, signal) {
    const controller = new AbortController();
    const timeout = new Error(`The repository didn't answer within ${this.#options.fetchTimeout} ms.`);
    timeout.name = 'TimeoutError';
    let reader = null;
    let timer;
    let onAbort;
    // The reader's own timeout and the shared fetch's signal both end the fetch, and both are raced, so a fetch or a
    // body that ignores the signal can't hold the lookup up. An abort is told apart from the timeout above.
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
      const etag = entityTag(response.headers?.get?.('etag'));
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
    const verification = await verifyAccountKeyChain(document.envelopes, this.#verifierOptions);
    if (!verification.verified) {
      return unverified(verification, `The chain was refused at seq ${verification.seq}: ${verification.code}. ${verification.message}`);
    }
    const state = verification.state;
    if (state.accountId !== accountId) return refused(LookupRefusal.WrongAccount, "The chain's genesis key is another account's.");
    if (!keyHistoryAgrees(document, await projectKeyHistory(document.envelopes, state))) {
      return refused(LookupRefusal.ProjectionDisagrees, "The document's head or key lines disagree with its envelopes.");
    }
    return found(document.envelopes, state, false, null);
  }

  // Step 8: decides what a verified chain does to the cache, by the push judge against the entry cached now rather than
  // the one the fetch started with.
  // - Extended and Settled replace the cached chain, with this fetch's time and ETag.
  // - AlreadyHeld (the same chain, a 304 included) renews it: the same chain and this fetch's time, with this fetch's
  //   ETag, or the cached one when this fetch has none (the home domain's are never kept), since the bytes are the same.
  // - Behind is answered with the cached chain, left as it is, and marked behind for #unconfirmed and #replay.
  // - Fork and ConflictBelowHead are Rewound, and the cached chain is kept.
  // The cached chain is verified again first (#verifiable), on every fetch, a 304 included, so a chain that stopped
  // verifying is never renewed. Verifying and judging await, and other accounts' lookups go on meanwhile; a fetched
  // chain with the cached head short-cuts to AlreadyHeld without the judge. The answer is applied only if the cached
  // entry is still the one it was judged against (nothing awaits between that check and the change), and otherwise
  // judged again, up to four times: another account's fetch can evict the entry while this one is judged.
  async #settle(accountId, result, etag, now) {
    for (let attempt = 0; attempt < MAXIMUM_SETTLE_ATTEMPTS; attempt++) {
      let current = this.#cache.get(accountId) ?? null;
      const anchor = current === null ? null : await this.#verifiable(accountId, current);
      let judged;
      if (anchor === null) judged = await this.#fresh(current, result);
      else if (same(anchor, result)) judged = { result: AccountKeyPushResult.AlreadyHeld };
      else judged = await this.#judgeOrUndecided(anchor, result);
      if ((this.#cache.get(accountId) ?? null) !== current) continue;
      if (anchor !== current) current = this.#replace(accountId, current, anchor);
      return this.#apply(accountId, current, judged, result, etag, now);
    }
    return fetched(unavailable('The cached chain kept changing while the fetched one was judged.'));
  }

  // Applies a judged answer to the cache, with the entry it was judged against.
  #apply(accountId, current, judged, result, etag, now) {
    switch (judged.result) {
      case AccountKeyPushResult.Extended:
      case AccountKeyPushResult.Settled:
      case AccountKeyPushResult.AlreadyHeld: {
        const kept = judged.result === AccountKeyPushResult.AlreadyHeld ? (etag ?? current?.etag ?? null) : etag;
        this.#store(accountId, current, { chain: result.chain, state: result.state, etag: kept, confirmed: now, bytes: bytesOf(result.chain) });
        return fetched(found(result.chain, result.state, result.fromCache, now.wall));
      }
      case AccountKeyPushResult.Behind:
        return fetched(foundIn(current), true, current.confirmed);
      case AccountKeyPushResult.Fork:
        return fetched(refused(LookupRefusal.Rewound,
          `The chain forks from the one already verified (head ${current.state.headSeq}) at seq ${judged.forkSeq}, and no settle decides it.`));
      case AccountKeyPushResult.ConflictBelowHead:
        return fetched(refused(LookupRefusal.Rewound,
          `The chain's entry at seq ${judged.seq} is signed by a device the chain already verified (head ${current.state.headSeq}) removed.`));
      case AccountKeyPushResult.Refused:
        return fetched(unverified(judged, `The chain was refused at seq ${judged.seq}: ${judged.code}.`));
      case UNDECIDED:
        return fetched(unavailable(judged.message));
      default:
        throw new Error(`Unexpected push result ${judged.result}.`);
    }
  }

  // The cached chain as it verifies now. It verified when it was stored, under this reader's verifier, but a
  // relying-party policy can change what verifies (bam.protocol#252's repair handoff). A chain that no longer verifies
  // is cut back to the entries before the one refused, which still verify and still anchor the account; the cut is
  // logged as a warning. When genesis itself is refused nothing is left, and the fetched chain is judged as if none
  // were cached.
  async #verifiable(accountId, cached) {
    const refusal = await verifyAccountKeyChain(cached.chain, this.#verifierOptions);
    if (refusal.verified) return cached;
    if (refusal.seq > 0) {
      const prefix = Object.freeze(cached.chain.slice(0, refusal.seq));
      const verified = await verifyAccountKeyChain(prefix, this.#verifierOptions);
      if (verified.verified) {
        this.#logger.warn(`The cached chain for account ${accountId} no longer verifies at seq ${refusal.seq} (${refusal.code}); `
          + `it is cut back to the ${refusal.seq} entries before it.`);
        return { chain: prefix, state: verified.state, etag: null, confirmed: cached.confirmed, bytes: bytesOf(prefix) };
      }
    }
    this.#logger.warn(`The cached chain for account ${accountId} no longer verifies at seq ${refusal.seq} (${refusal.code}), and no part of it does; `
      + 'it is dropped, and the account has no anchor until a chain verifies.');
    return null;
  }

  // The answer when no cached chain anchors the fetched one: Extended when nothing was cached. When the cached chain
  // was dropped (see #verifiable), the fetched chain is verified first, because a 304 or a same-head answer is the
  // cached chain itself, which hasn't been checked under the verifier as it is now.
  async #fresh(current, result) {
    if (current === null) return { result: AccountKeyPushResult.Extended, state: result.state, firstNewSeq: 0 };
    const verification = await verifyAccountKeyChain(result.chain, this.#verifierOptions);
    if (!verification.verified) {
      return { result: AccountKeyPushResult.Refused, code: verification.code, seq: verification.seq, message: verification.message };
    }
    return { result: AccountKeyPushResult.Extended, state: verification.state, firstNewSeq: 0 };
  }

  // The push judge, which rejects with a RangeError when the anchor doesn't verify. It just did in #verifiable, so this
  // can only happen with a policy that answers differently from one call to the next; the lookup is then unavailable
  // and the cache is left as it is. Anything else the judge throws is passed on.
  async #judgeOrUndecided(anchor, result) {
    try {
      return await this.#push.judge(anchor.chain, result.chain);
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      return { result: UNDECIDED, message: `The cached chain verified and then didn't, so the fetched chain couldn't be judged: ${error.message}` };
    }
  }

  // Puts the repaired anchor in place of the cached entry, or removes the entry when nothing of it verified.
  #replace(accountId, current, anchor) {
    if (anchor !== null) {
      this.#store(accountId, current, anchor);
      return anchor;
    }
    this.#cache.delete(accountId);
    this.#cachedBytes -= current.bytes;
    return null;
  }

  // Answers a lookup no source could, from the chain cached now (another account's fetch may have evicted it, or this
  // account's changed it) when it reaches the seq asked for.
  #fallback(accountId, minimumHeadSeq, message) {
    return this.#usable(this.#cache.get(accountId) ?? null, minimumHeadSeq, message, this.#now());
  }

  // A cached chain standing in for a source that couldn't answer: used when it reaches the seq and the repository or
  // the home domain confirmed it within maximumStaleFor; otherwise the lookup is unavailable, with `message` saying why.
  #usable(cached, minimumHeadSeq, message, now) {
    if (cached === null || cached.state.headSeq < minimumHeadSeq) return unavailable(message);
    return this.#confirmedWithin(cached, message, now);
  }

  // The cached chain, when the repository or the home domain confirmed it within maximumStaleFor; otherwise unavailable,
  // with `message` saying why the cache is answering.
  #confirmedWithin(cached, message, now) {
    const stale = this.#options.maximumStaleFor;
    if (stale !== null && !within(now, cached.confirmed, stale)) {
      return unavailable(`${message} The cached chain was last confirmed ${confirmedAgo(now, cached.confirmed)}, not within maximumStaleFor (${stale} ms).`);
    }
    return foundIn(cached);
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
      for (const [key, value] of this.#cache) if (oldest === null || value.confirmed.forward < oldest[1].confirmed.forward) oldest = [key, value];
      this.#cache.delete(oldest[0]);
      this.#cachedBytes -= oldest[1].bytes;
    }
    this.#cache.set(accountId, entry);
    this.#cachedBytes += entry.bytes;
  }
}

function isLevel(value) {
  return typeof value?.problem === 'function' && typeof value?.documentUri === 'function';
}

// Why a home domain can't be used with this repository, or null when it can (or there is none).
function homeProblem(level, home) {
  if (home === null) return null;
  if (!isLevel(home)) return 'homeDomain must be a RepositoryLevel.';
  const problem = home.problem();
  if (problem) return 'homeDomain: ' + problem;
  if (home.level !== level.level) return "The home domain must be at the repository's level.";
  if (new URL(String(home.baseUri)).href === new URL(String(level.baseUri)).href) return 'The home domain must be at another address than the repository.';
  return null;
}

function policyProblem(level, relyingParties) {
  if (relyingParties === null || relyingParties.level === null || relyingParties.level === level.level) return null;
  return `The relying-party policy is for ${relyingParties.level}; the reader reads ${level.level} chains.`;
}

function same(cached, result) {
  return cached.state.headSeq === result.state.headSeq && cached.state.headHash === result.state.headHash;
}

function entityTag(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return ETAG.test(trimmed) ? trimmed : null;
}

// One fetch's answer, whether it was the cached chain answering for a source that served an older one, and, then, when
// that chain was last confirmed.
function fetched(lookup, behind = false, confirmed = null) {
  return { lookup, behind, confirmed };
}

// How long ago `at` was, at `now`, both read on the two clocks ({ forward, wall }): the larger of the time elapsed on
// each, where a wall clock that reads earlier than it did at `at` counts as no time elapsed (bam.protocol#283). Setting
// the clock back then can't make anything younger, and a monotonic clock that stopped while the machine slept can't
// either. null when the age can't be measured: `at` is missing, a reading isn't a finite number (NaN, Infinity or
// -Infinity from an injected clock), or the forward clock reads earlier than it did, which performance.now never does
// (bam.protocol#280, bam.py#38).
function ageOf(now, at) {
  if (at === null || at === undefined) return null;
  const forward = now.forward - at.forward;
  const wall = now.wall - at.wall;
  // A reading that isn't a finite number (NaN or Infinity from an injected clock) is no reading: the age is unknown, so
  // nothing is fresh, within a limit or replayed, and the reader asks again (bam.js#53).
  if (!Number.isFinite(forward) || !Number.isFinite(wall) || forward < 0) return null;
  return Math.max(forward, wall, 0);
}

// Whether something confirmed at `at` is younger than `limit` at `now`. An unknown age is within no limit: a cached
// chain is then neither fresh nor within maximumStaleFor.
function within(now, at, limit) {
  const age = ageOf(now, at);
  return age !== null && age < limit;
}

// When a cached chain was confirmed, for a message: how long ago, or that its age is unknown, because a clock moved back
// or read a value that isn't a finite number (see ageOf). The message names every cause (bam.py#38).
function confirmedAgo(now, at) {
  const age = ageOf(now, at);
  return age === null ? "at a time the reader can't measure an age from (a clock moved back or read no number), so its age is unknown" : `${Math.round(age)} ms ago`;
}

// Every found result is made here, with its own copy of the envelopes: the cached chain is re-verified from its bytes
// and anchors the account against rewinding, so nothing handed out may alias it (bam.js#48 review). A result's chain
// is frozen, and a caller's writes into its envelopes stay in that result.
function found(chain, state, fromCache, fetchedAt) {
  return { kind: 'found', chain: Object.freeze(chain.map((envelope) => new Uint8Array(envelope))), state, fromCache, fetchedAt };
}

function foundIn(cached) {
  return found(cached.chain, cached.state, true, cached.confirmed.wall);
}

// A refused, unavailable or not-found answer is remembered and replayed to later lookups, and joined lookups share
// it, so it is frozen where it is made: a caller's write can't reach the next caller (bam.js#49 review). A found
// result is made per caller by found().
const NOT_FOUND = Object.freeze({ kind: 'notFound' });

function refused(code, message) {
  return Object.freeze({ kind: 'refused', code, message });
}

function unverified(refusal, message) {
  return Object.freeze({ ...refused(LookupRefusal.Unverified, message), chainRefusal: Object.freeze({ code: refusal.code, seq: refusal.seq }) });
}

function unavailable(message) {
  return Object.freeze({ kind: 'unavailable', message });
}

function bytesOf(chain) {
  return chain.reduce((sum, envelope) => sum + envelope.length, 0);
}
