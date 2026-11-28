// Node only: puts a StandInHost on a loopback socket, and can serve the repository's files beside it for
// the browser run.
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join, normalize, sep } from 'node:path';

const TYPES = { '.js': 'text/javascript', '.json': 'application/json', '.html': 'text/html' };

/**
 * Listens on a loopback port. With filesRoot, a GET under /__files/ serves a file from that directory,
 * and everything else goes to the host. Returns { origin, close }.
 */
export async function serve(host, { filesRoot = null } = {}) {
  const server = createServer(async (request, response) => {
    try {
      // request.url is the request target exactly as it arrived, which is what the host must judge.
      if (filesRoot && request.method === 'GET' && request.url.startsWith('/__files/')) {
        const relative = normalize(decodeURIComponent(request.url.slice('/__files/'.length).split('?')[0]));
        if (relative.startsWith('..') || relative.includes(':') || relative.startsWith(sep)) {
          response.writeHead(403).end();
          return;
        }
        try {
          const data = await readFile(join(filesRoot, relative));
          response.writeHead(200, { 'Content-Type': TYPES[extname(relative)] ?? 'application/octet-stream',
            'Cache-Control': 'no-store' }).end(data);
        } catch {
          response.writeHead(404).end();
        }
        return;
      }
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = new Uint8Array(Buffer.concat(chunks));
      const headers = {};
      for (const [name, value] of Object.entries(request.headers)) headers[name.toLowerCase()] = String(value);
      const reply = await host.respond(request.method, request.url, headers, body);
      const sent = { ...reply.extra, 'Content-Length': String(reply.body.length) };
      if (reply.contentType !== null) sent['Content-Type'] = reply.contentType;
      response.writeHead(reply.status, sent).end(reply.body);
    } catch (error) {
      response.writeHead(500, { 'Content-Type': 'text/plain' }).end(String(error?.stack ?? error));
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((resolve) => {
      server.closeAllConnections();
      server.close(resolve);
    }),
  };
}
