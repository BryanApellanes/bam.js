# bam.js

Call a Bam host from JavaScript as an authenticated actor, in the browser and in Node.

A Bam host knows its callers by key. An actor registers a public key under a handle, the host's
operator admits it, and from then on every request is signed with the private key. bam.js does the
key handling, the tokens and the signing. The wire it speaks is written down in
[bam.protocol's `spec/actor-auth.md`](https://github.com/BryanApellanes/bam.protocol/blob/bam_protocol/spec/actor-auth.md),
and bam.js is tested against the same known-answer vectors as the C# host and
[bam.py](https://github.com/BryanApellanes/bam.py).

Bodies are not encrypted by this library. Use HTTPS.

## Install

The npm package is `bam-protocol` (not published yet). From a checkout:

    npm install /path/to/bam.js

The package is named `bam-protocol`, not `bam.js`, to match the Python library: pypi.org refused `bam.py` as too
close to the existing `bampy`, and npm already has `bamjs` (bam.js#40, bam.py#10). The repository keeps its name,
and you import from `bam-protocol`, `bam-protocol/browser` and `bam-protocol/node`.

It has no dependencies. It needs WebCrypto and `fetch`: a current browser, or Node 22 or later. It is
ES modules only.

## A complete call, in the browser

```js
import { ActorClient } from 'bam-protocol';
import { openIndexedDbActorKeyStore } from 'bam-protocol/browser';

const keys = await openIndexedDbActorKeyStore();   // made the first time, kept in IndexedDB
const client = new ActorClient(
  'https://api.example.com',                       // the host, with no path
  'ada',                                           // your handle
  keys,
  { audience: 'https://api.example.com' },         // the value the host's operator gave you
);

await client.register();                           // once
console.log(await keys.fingerprint());             // give this and your handle to the operator

// after the operator has admitted you:
const result = await client.invoke('Sample.Greeter+Greet, Sample', { name: 'Ada' });
```

In Node, the only difference is where the key lives:

```js
import { openFileActorKeyStore } from 'bam-protocol/node';

const keys = await openFileActorKeyStore('~/.bam/api.example.com.pem');   // one key per host
```

`invoke` gets a token, renews it before it expires, and signs the request. To call any other endpoint
of the host:

```js
const response = await client.send('PUT', '/things/42?force=1', {
  body: '{"name":"x"}',
  headers: { 'Content-Type': 'application/json' },
});
console.log(response.status, new TextDecoder().decode(response.body));
```

## What you need to know

- **The key in the browser.** `openIndexedDbActorKeyStore` makes a P-256 key that cannot be exported:
  script can sign with it, and nothing can read it out. It belongs to the page's origin, so any script
  that runs on your origin can sign as the actor for as long as it runs there. It is gone when the
  site's storage is cleared, and the actor then has to register again.
- **The key file in Node.** `openFileActorKeyStore` creates a P-256 key the first time and reads it
  afterwards. On Unix the file is owner-only (0600), and a key file that its group or others can reach
  is refused. On Windows it takes the access rules of its directory, so keep it in your user profile.
  The file is not encrypted: WebCrypto cannot write a password-protected key file. Whoever can read
  the file can act as you. To keep the key somewhere better, pass your own key store: any object with
  `publicKey()`, `publicKeyPem()`, `fingerprint()` and `sign(bytes)`.
- **Proof versions, and one key per host.** By default a signed request does not name the host it is
  for (proof version 1), so a request captured at one host can be replayed, for a few minutes, at
  another host that knows the same key. Version 2
  ([bam.protocol#112](https://github.com/BryanApellanes/bam.protocol/issues/112)) signs the host's
  origin as well, so that proof fails anywhere else. Turn it on once the host accepts it:
  `{ proofVersion: 2 }`. The audience is the origin you pass to `ActorClient`; when the host's operator
  configured a different one (the host is reached through another name), pass it as `proofAudience`.
  bam.js never lowers the version because a host asks; a host that refuses it answers 401 with
  `Bam-Proof-Versions`, and changing the setting is your decision. Until every host you use accepts
  version 2, do not use one key at hosts that do not trust each other.
- **The audience is ASCII.** An internationalised host is written in its `xn--` form
  (`https://xn--bcher-kva.example`), and `http://127.1`-style spellings are refused rather than
  rewritten, so every client signs the same bytes. `canonicalOrigin(origin)` shows what will be signed.
- **HTTPS.** Plain `http` is accepted for a loopback address only. For a host on a network you trust,
  build the transport yourself: `{ transport: new FetchTransport(origin, { allowPlainHttp: true }) }`.
- **Calling another origin from a page.** The browser asks the host first (CORS). The host has to
  allow your page's origin, the `Authorization`, `Content-Type` and the `X-Bam-*` request headers
  (four, or five with `X-Bam-Proof-Version` for version 2),
  and expose `Retry-After` if you want it. bam.js sends no cookies.
- **Targets fetch would rewrite.** A request is signed over its target exactly as written, and
  `fetch` tidies URLs before it sends them: it resolves `..`, encodes a space, and drops an empty
  `?`. bam.js refuses such a target with an error before anything is sent, so the signature can never
  disagree with the wire. Write the target the way a URL is normally written and it passes. (bam.py
  can send those targets; a browser cannot.)
- **Redirects are not followed.** A redirect would carry your token to wherever it points.
- **Registering is not being admitted.** Until the operator admits your handle, every call but
  `register` is refused with 401 and the reason "Authentication failed." The host does not say more
  than that, on purpose.
- **Errors.** `register`, `token` and `invoke` throw `BamError` (`status`, `detail`, `retryAfter`)
  for a refusal and for an answer they cannot read. `send` returns the host's answer whatever its
  status, and throws `BamError` only when a token cannot be had. A network failure or a timeout before
  any status arrives is whatever `fetch` throws (or a `TimeoutError`), and an `invoke` may have run then
  too. Once a status has arrived, a body that is cut off or stalls is an `IncompleteAnswerError` from the
  transport; `invoke` turns it into `BamError` with that status and the original error as `cause`.
- **`mayHaveRun`.** `invoke` sets it on a `BamError` when the host answered 200 and the answer couldn't be
  used. A `mayHaveRun` that is false or missing is not a promise that the operation didn't run: a proxy's
  502 or 504, a dropped connection or a timeout can all follow an operation that ran.
- **Clocks.** A request is refused when your clock is more than five minutes from the host's.
- **Whole-number claims.** JavaScript reads `1.0` in JSON as the whole number 1, so bam.js accepts a
  token whose `iat` or `exp` is written that way. The C# host and bam.py do not. No host writes one.

## Typed service clients

A host that serves clients answers `GET /clients/{service}.json` with a `bam-service-description/1`
description of the service and a `Bam-Client-Statement` header: a `BAM-CLIENT-STATEMENT-1` signed with
the host key. bam.js checks the statement against the host key fingerprint your operator gave you, then
builds a client from the description. No code from the host runs, so a page under
`script-src 'self'` can do this.

```js
import { loadServiceClient, serviceClientInfo } from 'bam-protocol';

const sample = await loadServiceClient(client, {    // client is your ActorClient
  service: 'SampleService',
  pins: ['1fd53a0e…'],                              // the host key fingerprint(s) your operator gave you
});
console.log(serviceClientInfo(sample).list);        // whose list this is, such as Execute
const order = await sample.GetOrder(9007199254740993n);
```

`loadServiceClient` reads the host's keys from `GET /actor/server-key`, computes each key's
fingerprint (lower-case hex SHA-256 of its SubjectPublicKeyInfo) and uses only a key whose fingerprint
is pinned; the fingerprint the host publishes beside it is not trusted. It then fetches the description with
your actor token, checks the statement and calls `createServiceClient`. To fetch it yourself, call
`verifyClientStatement({ header, body, hostKeys, pins, audience, service, language: 'json' })` with the
bytes you received and pass the result to `createServiceClient(client, verified)`, or pass
`{ body, header, hostKeys, pins, service }` and it checks them for you. There is no way to build a
client from a parsed object.

- **Pins.** Only keys whose fingerprint is in `pins` are trusted. Nothing is pinned on first use. During
  a planned key change, pin both the current and the next fingerprint, as your operator says.
- **What is checked.** The signature, by a pinned key; that the statement is for the origin your
  `ActorClient` calls, the service and `json`; the SHA-256 of the bytes received; that it was signed no
  more than five minutes ahead of your clock; and that it is not older than one already accepted for the
  same host, service, language and list, unless it signs the same body (an equal time is accepted).
  A statement refused for any reason is never remembered. Any failure throws
  `ClientStatementRefusal` with a `reason`.
- **Lists.** The statement names whose list the description is (an access level, or `all`). Pass
  `expectedList` to refuse any other. Without it, the list is reported in `serviceClientInfo(client)`,
  and `listChange` (`{from, to}`) names the old and new list when it differs from the last one
  accepted. A change of list is never refused, and the new list's times start fresh.
- **What is remembered.** The newest accepted time per host, service and list is kept in memory for the
  page (`pageStatementMemory`). A reload, or `pageStatementMemory.forget()`, starts again with nothing
  remembered, and then any validly signed statement is accepted. Pass your own `ClientStatementMemory`
  as `memory` to keep it apart.
- **Descriptions refused.** Another format or wire format, `kind: "peer"` (peer clients aren't
  supported yet), an operation id that names another service or method, and names JavaScript can't use
  (`RESERVED_NAMES`, such as `then`, `constructor` and `__proto__`) throw `ServiceDescriptionRefusal`.
- **Calls.** Each operation is an async method taking its parameters in order. It calls
  `ActorClient.invoke` with `Format: "bam-wire/1"`. A refusal throws `BamError` with the host's status
  and reason. A 200 without `Bam-Wire-Format: bam-wire/1`, one whose body isn't JSON, one whose body is
  cut off or stalls, or an empty one where a result is described, throws `BamError` with `mayHaveRun`
  set: the operation may have run, and it is not tried again. A failure before any status arrives is
  whatever `fetch` throws, and the operation may have run then too.
- **Values.** `long`, `ulong`, `int128` and `uint128` are `bigint` (as arguments a safe integer or
  decimal digits also work), each checked against its type's range, so a `ulong` or `uint128` can't be
  negative. `decimal` is text such as `"19.50"`, never a number. `bytes` is a `Uint8Array`. Enums are
  their names; a flags value is a list of its single-bit names in declaration order, `[]` for none.
  Dates, guids, URIs and time spans are text. An object or a map argument is a plain object; a `Map`, a
  `Date` or a class instance is refused with a `TypeError` before anything is sent.

## Checking a content signature

A SKIP content signature says which account signed a post, a photo or a video, and when
(bam.protocol's `spec/content-signature.md`). `verifyContent(content, envelope, rules)` checks a file
against its `.bamsig`, and `verifyInline(text, rules)` checks a post whose last line is
`bam-signature:` plus base64url. Both take the exact bytes as `Uint8Array`s and mirror bam.protocol's
C# `ContentSignatureVerifier`:

1. the envelope and payload decode (`MalformedEnvelope`, `EnvelopeTooLarge`, `MalformedPayload`);
2. the content's length and SHA-256 match (`ContentMismatch`);
3. the signature is strict DER with a low S and verifies under the process certificate's P-256 key
   (`NonCanonicalSignature`, `BadSignature`), and that certificate's critical `chainRef` names the
   payload's account (`AccountMismatch`);
4. your `rules.check(check)` decides the certificates and the chain, and the reference time
   (`CertificateRefused` with its code).

```js
import { verifyInline, utf8 } from 'bam-protocol';

const result = await verifyInline(utf8(postText), rules); // rules: the SKIP rules, or RULES_NOT_PORTED
if (result === null) console.log('no signature line');
else if (result.verified) console.log(result.accountId, result.type, result.referenceTime, result.timeFromReceipt);
else console.log(result.refusal, result.certificateCode, result.message);
```

`rules.check` gets `{ envelope, payload, processCertificate, deviceCertificate, processChainRef }`,
with the certificates as DER bytes. It returns `{ accepted: true, referenceTime, timeFromReceipt }` or
`{ accepted: false, code, message }`. The SKIP certificate and chain rules
(socialkeyinfrastructure.io's `SkipContentCertificateRules`) aren't ported yet. Until they are, step 4
is yours: anything but `accepted: true` is a refusal.

**Steps 1 to 3 don't establish the account.** Whoever makes a process certificate writes its `chainRef`,
so steps 1 to 3 prove only that some key signed the payload and that a certificate *claims* the
account. `verified` and `accountId` mean the account signed only when your `rules.check` proves the
process certificate chains, through the device certificate, to that account's key chain. Rules that
accept without that check make every forged post verify, so never accept by default. Until the SKIP
rules are ported, a page showing steps 1 to 3 should pass `RULES_NOT_PORTED`: it refuses everything
with the code `RulesNotPorted`, so nothing reads as verified.

**A known divergence from C#** (bam.protocol#202). This verifier reads tbsCertificate strictly as DER:
- minimal lengths;
- no explicit v1 version;
- RFC 5280 times;
- the SubjectPublicKeyInfo shape;
- OID arcs of at most 32 bytes.

It refuses what fails at step 3 (`BadSignature`), or for the device certificate with
`MalformedCertificate`. The C# verifier leaves DER inside tbsCertificate to its platform's X.509 loader
and the certificate rules, so for those certificates it can give a different refusal code. No valid
vector is affected. bam.protocol#202 moves the strict reading into the spec.

## Reading an account's keys

An account's keys live in its account key chain: a signed, hash-linked log of which device keys speak
for it (bam.protocol's `spec/account-key-chain.md`). A key repository publishes each chain at
`{base}keys/{accountId}` (`spec/key-history.md`). The repository is a mirror, not a root of trust:
`KeyHistoryReader` checks every document from genesis before it hands you a chain.

```js
import { KeyHistoryReader, RepositoryLevel } from 'bam-protocol';

const reader = new KeyHistoryReader({
  level: new RepositoryLevel({ level: 'dev', baseUri: 'https://dev.keys.example/' }),
});

const result = await reader.lookup(accountId, chainRef.seq);   // 64 hex digits; the seq you need, or 0
if (result.kind === 'found') {
  console.log(result.state.headSeq, result.state.keyStatusAt(fingerprint));   // current, removed or unknown
  console.log(result.state.resolveChainRef(chainRef, fingerprint, 'device')); // Resolved, or why not
} else {
  console.log(result.kind, result.code, result.message);   // notFound, refused or unavailable
}
```

What it checks, in order: the document is at most `maximumDocumentBytes` (`TooLarge`), reads as JSON
under the spec's rules (`Malformed`), names the reader's level and the account asked for
(`WrongLevel`, `WrongAccount`), its envelopes verify from genesis at that level (`Unverified`), and its
head and key lines agree with them (`ProjectionDisagrees`). Then it judges the chain against the one
it already holds for the account, as a domain judges a pushed chain (`AccountKeyChainPush`, below;
bam.protocol#273). A longer chain replaces it, and so does a fork that a recovery passkey listed
before the fork settled. A shorter one is answered with the one it holds. Any other chain that differs
(a fork nothing settles, or a removed device rewriting history) is `Rewound`, and the one it holds
stays.

- **Levels.** A reader is for one level, `dev`, `test` or `prod`, and has no default. It refuses
  another level's document, and the verifier refuses a chain whose genesis names another level.
- **The cache.** A chain that reaches the seq you ask for is used for `cacheFor` (5 minutes) without
  asking again; after that the reader asks with `If-None-Match`. A 404 is `notFound`, but the reader
  keeps the chain it held, so a repository can't make it forget one. The cache holds at most
  `maximumCachedAccounts` accounts and `maximumCachedBytes` of envelopes, and the oldest go first. A
  restart forgets it. A found result's `fetchedAt` says when the repository (or the home domain) last
  confirmed its chain, on the reader's clock.
  Each found result carries its own frozen copy of the envelopes, so writing into one can't change
  the chain the reader holds. Its `state` is frozen and shared, and its `devices`, `recoveries` and
  `deviceListedAt` hand out fresh copies of the key bytes on every read, so read them once rather
  than in a loop. Every other answer (refused, unavailable, not found) is frozen (bam.js#49). Nothing answered from the cache is older than `maximumStaleFor`, a
  replayed answer for a seq past the head included.
- **Asking less.** Lookups for one account share one request while it is in flight. After an answer,
  the reader answers that account again without asking for `refetchAfter` (15 seconds), even for a
  seq past the head it was just served, and for `notFoundFor` (1 minute) after a 404, so a caller
  can't make it fetch once per lookup (bam.protocol#260). The bound is per account: every new account
  id still costs one fetch, so a host that lets anonymous callers look accounts up should still
  rate-limit them. Zero turns either off.
- **Offline.** When the repository can't be reached, takes longer than `fetchTimeout` (10 seconds,
  body included), breaks off, redirects or answers any other status, a cached chain that reaches the
  seq is used, as long as it was confirmed within `maximumStaleFor` (1 day; `null` for no bound;
  bam.protocol#249). It can't show a removal made since. Otherwise the answer is `unavailable`: treat
  it as unverified, never as valid. A repository that serves an older chain than the one held gets the
  same limit.
- **The home domain.** Give the reader `homeDomain`, a `RepositoryLevel` at the same level and another
  address (the account server's copy, such as whoiam.is), and it asks there when the repository is
  down, under the same checks and against the same cache. Its 404 counts as unavailable, a document
  from it that doesn't read or is too large counts as it being down (with a warning to `logger`), and
  its ETags are never kept or sent.
- **Recovery passkeys.** Give `options.relyingParties` (see below) to read chains with passkey-signed
  entries, such as a settled fork; without it they are `Unverified`. When the policy changes so a
  cached chain no longer verifies, the reader cuts it back to the entries that still do and warns.
- **Warnings** go to `logger.warn(message)`, `console.warn` by default.
- **Redirects are not followed**, and the reader sends no cookies and no referrer.
- **In a browser,** the key repository must answer cross-origin reads: `Access-Control-Allow-Origin`
  for your page's origin (or `*`), `Access-Control-Allow-Headers: If-None-Match`, and
  `Access-Control-Expose-Headers: ETag`. Without them the browser blocks the read, and the reader
  treats it as an unreachable repository: it uses a cached chain that reaches the seq, or answers
  `unavailable`. Without the ETag header exposed, every revalidation fetches the whole document again.
  (bam.protocol#256 adds these headers to the spec and the repository.)
- **Aborting.** `lookup(accountId, seq, signal)` rejects with the signal's reason when you abort.
  A fetch other lookups share goes on for them; it stops when every lookup waiting on it has aborted.
  The reader's own timeout is not an abort; it gives `unavailable` or the cached chain.

To see it work, `node examples/key-history-demo.mjs` serves the vector documents from a loopback
stand-in repository, looks the vector account up with a `dev` reader, and prints its key lines.

`verifyAccountKeyChain(envelopes, { level })` verifies a chain you already have, and
`decodeKeyHistory`, `projectKeyHistory` and `keyHistoryAgrees` are the reader's steps on their own.

### Recovery passkeys

A recovery passkey listed on the chain may sign `remove-device`, `mark-compromised` and `settle` (the
entry that decides a fork, bam.protocol#252). Its signature is a WebAuthn assertion, and the verifier
only accepts one for a relying party you name, from one of that party's origins:

```js
import { RelyingPartyPolicy, verifyAccountKeyChain } from 'bam-protocol';

const relyingParties = RelyingPartyPolicy.forLevel('dev', [
  { rpId: 'whoiam.is', origins: ['https://dev.whoiam.is'] },
]);
const result = await verifyAccountKeyChain(envelopes, { level: 'dev', relyingParties });
```

Without `relyingParties` (or with `RelyingPartyPolicy.NONE`), every passkey-signed entry is refused
as `RpIdNotAllowed`. A policy for another level than the verifier's throws. The key history reader
takes one as `options.relyingParties`, and verifies without one by default.

The assertion is held to the one form the C# verifier reads: its clientDataJSON must be strict JSON
with no repeated member, no integer longer than 380 characters and at most 64 nested containers.
`add-recovery` lists only ES256 keys on P-256, and a Software device key can't add or remove one.

Not here yet: the delayed entries, a passkey's `add-device` and `reset-devices` (bam.protocol#253).
They are refused as `NotYetSupported`, as the C# verifier refuses them.

### Judging a pushed chain

A domain that holds an accepted chain judges each chain pushed to it with `AccountKeyChainPush`
(bam.protocol#252), using the same options as its verifier:

```js
import { AccountKeyChainPush, AccountKeyPushResult } from 'bam-protocol';

const judge = new AccountKeyChainPush({ level: 'dev', relyingParties });
const result = await judge.judge(acceptedEnvelopes, pushedEnvelopes);
if (result.accepted) store(pushedEnvelopes);   // Extended, or Settled: a recovery passkey decided a fork
else if (result.result === AccountKeyPushResult.Fork) console.log('the chains split at', result.forkSeq);
```

The other results are `AlreadyHeld`, `Behind`, `Refused` (the push doesn't verify) and
`ConflictBelowHead` (a removed device key rewrote history). A bad push never rejects; the judge
rejects only when the accepted chain itself doesn't verify, since the domain's own record then needs
repair.

## Tests

    npm test                # Node: the vectors, the client against a stand-in host, real sockets
    npm ci && npm run test:browser   # the same tests in an installed Chrome or Edge

The vectors in `test/vectors` are copied from bam.protocol by `tools/sync-vectors.mjs`;
`test/vectors/SOURCE.md` names the commit. `tools/produce-vectors.mjs` writes signatures, tokens and
proofs made by bam.js for another implementation to verify.

## The earlier bam.js

The code that lived in this repository until 2022 is unrelated to this client. It is kept, unchanged,
on the `bam-js` branch. Nothing on `main` builds on it.
