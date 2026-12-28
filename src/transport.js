// Sends a request whose target reaches the wire exactly as it was signed.
import { bodyBytes } from './encoding.js';

/** What came back. Header names are lower case. body is a Uint8Array. */
export class Response {
  constructor(status, headers = {}, body = new Uint8Array(0)) {
    this.status = status;
    this.headers = headers;
    this.body = body;
  }

  header(name) {
    return this.headers[name.toLowerCase()];
  }
}

/**
 * The host's status arrived but its body did not: the connection closed partway through, or the time ran out while
 * the body was being read. status is the status that arrived; cause is what fetch or the timer gave.
 */
export class IncompleteAnswerError extends Error {
  constructor(status, cause) {
    super(`The host answered ${status}, but its answer ended before it was complete: ${cause?.message ?? String(cause)}`, { cause });
    this.name = 'IncompleteAnswerError';
    this.status = status;
  }
}

function isLoopback(hostname) {
  const host = hostname.toLowerCase();
  return host === 'localhost' || host === '[::1]' || /^127(\.\d{1,3}){3}$/.test(host);
}

/**
 * Talks to one origin with fetch, in the browser and in Node.
 *
 * Plain http is accepted for a loopback address only, unless allowPlainHttp is set.
 *
 * fetch tidies a URL before sending it: it resolves dot segments, re-encodes some characters and drops an
 * empty query. A request proof signs the target as written, so a target fetch would change is refused
 * here, before anything is sent, with an error that says so. Encode the target the way a URL is
 * normally written and it passes.
 *
 * Redirects are not followed: a redirect would carry the bearer token to wherever it points.
 *
 * timeoutMs covers the whole exchange, from sending the request to the last byte of the answer. The
 * transport keeps that time itself and does not rely on fetch to end a read that has stalled.
 *
 * A failure before any status arrives is whatever fetch throws, or a TimeoutError. Once a status has arrived, a body
 * that is cut off or stalls is an IncompleteAnswerError carrying that status, with the original error as its cause.
 */
export class FetchTransport {
  #origin;
  #timeoutMs;
  #fetch;

  constructor(origin, { timeoutMs = 30000, allowPlainHttp = false, fetch: fetchFunction } = {}) {
    let url;
    try {
      url = new URL(origin);
    } catch {
      throw new Error('The origin is a URL like https://api.example.com');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error('The origin is a URL like https://api.example.com');
    }
    if (url.protocol === 'http:' && !allowPlainHttp && !isLoopback(url.hostname)) {
      throw new Error('Plain http would send the tokens in the clear. Use https, or pass allowPlainHttp for ' +
        'a host on a network you trust.');
    }
    if (url.pathname !== '/' || url.search || url.hash || origin.includes('?') || origin.includes('#') ||
        url.username || url.password) {
      throw new Error("The origin has no path, query or fragment. Put the path in each request's target.");
    }
    // A timer takes whole milliseconds up to 2^31 - 1. Anything else would fire at once.
    if (typeof timeoutMs !== 'number' || !(timeoutMs >= 1) || timeoutMs > 2147483647) {
      throw new Error('timeoutMs is a number of milliseconds from 1 to 2147483647.');
    }
    this.#origin = url.origin;
    this.#timeoutMs = timeoutMs;
    this.#fetch = fetchFunction ?? ((...parameters) => globalThis.fetch(...parameters));
  }

  /** The target as fetch will put it on the wire, or an error when fetch would send something else. */
  wireTarget(target) {
    let url;
    try {
      url = new URL(this.#origin + target);
    } catch {
      url = null;
    }
    if (typeof target !== 'string' || target[0] !== '/' || url === null || url.origin !== this.#origin ||
        url.pathname + url.search !== target) {
      throw new Error(`fetch would not send the target ${JSON.stringify(target)} as written, so its request ` +
        'proof would fail. Write it without dot segments, an empty query or a fragment, and percent-encode ' +
        'characters a URL does not carry as they are.');
    }
    return url.href;
  }

  async send(method, target, headers, body) {
    const url = this.wireTarget(target);
    const bytes = bodyBytes(body);
    const controller = new AbortController();
    let reader = null;
    let late = null;
    let status = null;
    let timer;
    const deadline = new Promise((resolve, reject) => {
      timer = setTimeout(() => {
        const error = new Error(`The host did not finish answering within ${this.#timeoutMs} ms.`);
        error.name = 'TimeoutError';
        late = error;
        reject(status === null ? error : new IncompleteAnswerError(status, error));
        // Ending the request is asked for both ways. Neither is waited on: the caller already has its
        // answer, and a read that ignores the signal must not hold it up.
        controller.abort(error);
        if (reader !== null) Promise.resolve().then(() => reader.cancel(error)).catch(() => {});
      }, this.#timeoutMs);
    });
    const exchange = (async () => {
      const reply = await this.#fetch(url, {
        method,
        headers,
        body: bytes.length > 0 ? bytes : undefined,
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        signal: controller.signal,
      });
      status = reply.status;
      const received = {};
      reply.headers.forEach((value, name) => {
        received[name.toLowerCase()] = value;
      });
      let body;
      try {
        body = await this.#read(reply, (opened) => {
          reader = opened;
          // An answer that starts after the deadline is not read at all.
          if (late !== null) {
            Promise.resolve().then(() => opened.cancel(late)).catch(() => {});
            throw late;
          }
        });
      } catch (error) {
        throw new IncompleteAnswerError(reply.status, error);
      }
      return new Response(reply.status, received, body);
    })();
    try {
      return await Promise.race([exchange, deadline]);
    } finally {
      clearTimeout(timer);
    }
  }

  async #read(reply, opened) {
    if (!reply.body) return new Uint8Array(0);
    const reader = reply.body.getReader();
    opened(reader);
    const chunks = [];
    let length = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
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
}
