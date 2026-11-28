// Sends a request whose target reaches the wire exactly as it was signed.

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
    const hasBody = body && body.length > 0;
    const reply = await this.#fetch(url, {
      method,
      headers,
      body: hasBody ? body : undefined,
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    const received = {};
    reply.headers.forEach((value, name) => {
      received[name.toLowerCase()] = value;
    });
    return new Response(reply.status, received, new Uint8Array(await reply.arrayBuffer()));
  }
}
