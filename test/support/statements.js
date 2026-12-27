// Test helpers for BAM-CLIENT-STATEMENT-1: the shared vectors, and statements signed here with their test keys.
import {
  CLIENT_STATEMENT_TAG, MemoryActorKeyStore, b64Decode, b64urlEncode, toHex, utf8,
} from '../../src/index.js';
import { jwkOf, readVector } from './harness.js';

// The statement and description vectors are not on bam.protocol's main branch yet; see test/vectors/pending/SOURCE.md.
export const statementVectors = await readVector('pending/client-statement.json');
export const descriptionVectors = await readVector('pending/service-description.json');

export const AUDIENCE = 'https://api.example.test';
export const SERVICE = 'SampleService';
export const NOW = 1790000000;
export const hostKeys = statementVectors.keys.map((key) => b64Decode(key.spkiNamedCurveBase64));
export const pinOf = (name) => statementVectors.keys.find((key) => key.name === name).fingerprint;
export const HOST_PIN = pinOf('client-statement host');
export const bodyOf = (name) => b64Decode(statementVectors.bodies[name]);

export async function sha256Hex(bytes) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

const signers = new Map();
async function signer(name) {
  if (!signers.has(name)) {
    signers.set(name, await MemoryActorKeyStore.fromJwk(jwkOf(statementVectors.keys.find((key) => key.name === name))));
  }
  return signers.get(name);
}

/** A Bam-Client-Statement header over body, signed here with a vector key. Any line can be replaced. */
export async function signStatement(body, {
  tag = CLIENT_STATEMENT_TAG, audience = AUDIENCE, service = SERVICE, language = 'json', list = 'Execute', bodyHash,
  descriptionHash, signedAt = NOW, key = 'client-statement host',
} = {}) {
  const hash = bodyHash ?? await sha256Hex(body);
  const text = [tag, audience, service, language, list, hash, descriptionHash ?? hash, String(signedAt)].join('\n');
  const signature = await (await signer(key)).sign(utf8(text));
  return b64urlEncode(utf8(text)) + '.' + b64urlEncode(signature);
}

/** The options verifyClientStatement takes for a vector case's client. */
export function optionsFor(client, memory) {
  return {
    hostKeys,
    pins: client.pinnedFingerprints,
    audience: client.configuredAudience,
    service: client.askedService,
    language: client.askedLanguage,
    expectedList: client.expectedList ?? null,
    clock: () => client.nowUnixSeconds,
    memory,
  };
}
