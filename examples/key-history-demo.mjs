// Looks an account's keys up from a local stand-in key repository and prints its key lines.
//
//   node examples/key-history-demo.mjs [headSeq]
//
// The stand-in serves the vector documents from test/vectors/key-history.json at GET /keys/{accountId}, on a loopback
// port, the way a real repository serves them at https://dev.keys.{domain}/keys/{accountId}. The reader checks the
// document from genesis before it prints anything, so a tampered document prints its refusal instead.
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { KeyHistoryReader, RepositoryLevel, projectKeyHistory } from '../src/index.js';

const vectors = JSON.parse(await readFile(new URL('../test/vectors/key-history.json', import.meta.url), 'utf8'));
const headSeq = Number(process.argv[2] ?? 9);
const served = vectors.documents.find((document) => document.headSeq === headSeq);
if (!served) throw new Error(`No vector document has head seq ${headSeq}; try ${vectors.documents.map((d) => d.headSeq).join(', ')}.`);

const server = createServer((request, response) => {
  if (request.method === 'GET' && request.url === `/keys/${vectors.accountId}`) {
    response.writeHead(200, { 'content-type': 'application/json', etag: `"head-${headSeq}"` });
    response.end(served.documentJson);
    return;
  }
  response.writeHead(404).end();
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

try {
  const { port } = server.address();
  const reader = new KeyHistoryReader({ level: new RepositoryLevel({ level: vectors.level ?? 'dev', baseUri: `http://127.0.0.1:${port}/` }) });
  const result = await reader.lookup(vectors.accountId, 0);
  if (result.kind !== 'found') {
    console.log(result.kind, result.code ?? '', result.message ?? '');
    process.exitCode = 1;
  } else {
    const projected = await projectKeyHistory(result.chain, result.state);
    console.log(`account ${result.state.accountId}, level ${result.state.level}, head seq ${result.state.headSeq}`);
    for (const key of projected.keys) {
      const status = key.removal ? `removed at seq ${key.removal.removedSeq} (${key.removal.reason})` : 'current';
      console.log(`${key.fingerprint.slice(0, 16)}…  ${key.role.padEnd(7)}  ${key.name.padEnd(12)}  ${key.protection.padEnd(9)}  added at seq ${key.addedSeq}, ${status}`);
    }
  }
} finally {
  server.close();
}
