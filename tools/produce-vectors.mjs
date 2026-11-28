// Writes signatures, tokens and request proofs made by bam.js with the test keys, for another
// implementation to verify.
//
//     node tools/produce-vectors.mjs <output file>
//
// The output has the shape of bam.protocol's spec/vectors/csharp-produced.json, so the C# vector tests can
// read it in that file's place. WebCrypto signs with a random nonce each time, so two runs differ.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MemoryActorKeyStore, ProofSigner, b64Encode, compose, decodeToken, encodeToken, toHex, utf8 } from '../src/index.js';
import { jwkOf } from '../test/support/harness.js';

const NOW = 1790000000;
const output = process.argv[2];
if (!output || process.argv.length !== 3) {
  console.error('usage: node tools/produce-vectors.mjs <output file>');
  process.exit(2);
}
const vectors = join(dirname(fileURLToPath(import.meta.url)), '..', 'test', 'vectors');
const keys = Object.fromEntries(JSON.parse(readFileSync(join(vectors, 'keys.json'), 'utf8')).keys.map((key) => [key.name, key]));
const store = (name) => MemoryActorKeyStore.fromJwk(jwkOf(keys[name]));
const [actor, server, other] = await Promise.all(['actor', 'server', 'other'].map(store));
const text = await compose('POST', '/invoke', NOW, 'javascript-nonce-0001', utf8('{}'));

const signature = async (name, signer, verifies) => ({ name, key: 'actor', text, algorithm: 'SHA256WITHECDSA',
  signatureBase64: b64Encode(await signer.sign(utf8(text))), verifies });

const token = async (name, key, signer, claims) => {
  const encoded = await encodeToken(claims, (data) => signer.sign(data));
  if (JSON.stringify(decodeToken(encoded)) !== JSON.stringify(claims)) throw new Error('the token did not read back');
  return { name, key, claims, signingInput: encoded.slice(0, encoded.lastIndexOf('.')), token: encoded };
};

const proof = async (name, method, target, body) => ({ name, method, target, bodyHex: toHex(body),
  headers: await new ProofSigner(actor, { clock: () => NOW }).sign(method, target, body), verified: true });

const body = utf8('{"OperationIdentifier":"Sample.Greeter+Greet, Sample","Arguments":{"name":"Ada"}}');
const document = {
  description: 'Written by bam.js (tools/produce-vectors.mjs) with the keys in keys.json.',
  signatures: [
    await signature('signed by bam.js', actor, true),
    await signature('signed by bam.js with another key', other, false),
  ],
  tokens: [
    await token('a client token from bam.js', 'actor', actor, { sub: 'ada', sid: '0123456789abcdef0123456789abcdef',
      iss: 'client', iat: NOW, exp: NOW + 120, aud: 'https://api.example.test' }),
    await token('a server token from bam.js', 'server', server, { sub: 'ada', sid: '00112233445566778899aabbccddeeff',
      iss: 'bam', iat: NOW, exp: NOW + 2700, kfp: keys.actor.fingerprint }),
  ],
  requestProofs: {
    nowUnixSeconds: NOW,
    signingKey: 'actor',
    cases: [
      await proof('a POST signed by bam.js', 'POST', '/invoke?trace=1', body),
      await proof('a GET signed by bam.js', 'GET', '/things', new Uint8Array(0)),
      await proof('an awkward target signed by bam.js', 'PUT', '/a%20b/caf%C3%A9?x=%2F&y=a+b', utf8('x')),
    ],
    replays: [await proof('a bam.js proof sent twice', 'POST', '/invoke', body)],
  },
};
writeFileSync(output, JSON.stringify(document, null, 2) + '\n');
console.log('wrote', output);
