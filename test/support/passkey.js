// Recovery passkeys for tests: the vector recovery key signs real WebAuthn assertions, so a test can write any
// passkey-signed entry and then bend one part of its assertion.
import {
  MemoryActorKeyStore, RelyingPartyPolicy, SignatureKind, b64Decode, b64urlDecode, b64urlEncode, canonicalizeSignature, challengeFor,
  encodeAccountKeyEntry, encodeAccountKeyEnvelope, envelopeHash, fromHex, rpTag, utf8,
} from '../../src/index.js';
import { readVector } from './harness.js';

export const PASSKEYS = await readVector('account-key-chain-passkeys.json');
export const PUSH = await readVector('account-key-chain-push.json');

/** The relying-party policy a vector file says to verify with. */
export function policyOf(vectors) {
  return RelyingPartyPolicy.forLevel(vectors.relyingPartyPolicy.level, vectors.relyingPartyPolicy.relyingParties);
}

export const POLICY = policyOf(PASSKEYS);
export const RP_ID = PASSKEYS.recovery.rpId;
export const ORIGIN = PASSKEYS.recovery.origin;

/** A vector key: its fingerprint, SubjectPublicKeyInfo and a key store holding its private scalar. */
export async function vectorKey(name, vectors = PASSKEYS) {
  const item = vectors.keys.find((key) => key.name === name);
  const spki = b64urlDecode(item.spkiBase64Url);
  const point = spki.subarray(-64);
  const store = await MemoryActorKeyStore.fromJwk({
    kty: 'EC', crv: 'P-256', d: b64urlEncode(fromHex(item.privateScalarHex)), x: b64urlEncode(point.subarray(0, 32)), y: b64urlEncode(point.subarray(32)),
  });
  return { name, spki, point, fingerprint: item.fingerprint, store };
}

/** An ES256 P-256 COSE_Key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}. */
export function coseKeyOf(point) {
  return Uint8Array.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...point.subarray(0, 32), 0x22, 0x58, 0x20, ...point.subarray(32)]);
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

/** A recovery passkey: a P-256 key listed under an RP id, a salt and a credential id. */
export class RecoveryPasskey {
  static async create({ keyName = 'account passkey recovery', salt, credentialId, rpId = RP_ID, origin = ORIGIN } = {}) {
    const passkey = new RecoveryPasskey();
    passkey.key = await vectorKey(keyName);
    passkey.salt = salt ?? fromHex(PASSKEYS.recovery.saltHex);
    passkey.credentialId = credentialId ?? b64urlDecode(PASSKEYS.recovery.credentialBase64Url);
    passkey.rpId = rpId;
    passkey.origin = origin;
    passkey.rpTag = await rpTag(passkey.salt, rpId);
    return passkey;
  }

  listing() {
    return { op: 'add-recovery', rpTag: this.rpTag, credentialId: this.credentialId, coseKey: coseKeyOf(this.key.point) };
  }

  signer() {
    return { rpId: this.rpId, credentialId: this.credentialId };
  }

  /**
   * Signs an entry. `clientData` is bytes to use as clientDataJSON, or members that replace the browser's (undefined
   * drops one, and a value with a `json` member is written as that raw JSON text); the rest bend the rest.
   */
  async envelope(entry, { clientData, authenticatorData, flags = 0x05, rpId, salt } = {}) {
    const payload = encodeAccountKeyEntry(entry);
    let clientJson;
    if (clientData instanceof Uint8Array) {
      clientJson = clientData;
    } else {
      const members = { type: 'webauthn.get', challenge: await challengeFor(payload), origin: this.origin, crossOrigin: false, ...clientData };
      const parts = Object.entries(members).filter(([, value]) => value !== undefined)
        .map(([name, value]) => JSON.stringify(name) + ':' + (value?.json ?? JSON.stringify(value)));
      clientJson = utf8('{' + parts.join(',') + '}');
    }
    const data = authenticatorData ?? Uint8Array.from([...await sha256(utf8(this.rpId)), flags, 0, 0, 0, 0]);
    const signed = Uint8Array.from([...data, ...await sha256(clientJson)]);
    const signature = canonicalizeSignature(await this.key.store.sign(signed));
    return encodeAccountKeyEnvelope({
      kind: SignatureKind.WebAuthn, payload, authenticatorData: data, clientDataJson: clientJson, signature, rpId: rpId ?? this.rpId, salt: salt ?? this.salt,
    });
  }
}

/** Writes the passkey vectors' account: the first `base` envelopes of their chain, then entries a test adds. */
export class PasskeyChain {
  constructor(base = 4) {
    this.envelopes = PASSKEYS.chain.slice(0, base).map((item) => b64Decode(item.envelopeBase64));
  }

  async entry(operation, signer) {
    return { accountId: PASSKEYS.accountId, seq: this.envelopes.length, prev: await envelopeHash(this.envelopes.at(-1)), operation, signer };
  }

  async byDevice(key, operation) {
    const payload = encodeAccountKeyEntry(await this.entry(operation, { deviceFingerprint: key.fingerprint }));
    const signature = canonicalizeSignature(await key.store.sign(payload));
    this.envelopes.push(encodeAccountKeyEnvelope({ kind: SignatureKind.Der, payload, signature }));
    return this;
  }

  async byPasskey(passkey, operation, bend) {
    this.envelopes.push(await passkey.envelope(await this.entry(operation, passkey.signer()), bend));
    return this;
  }
}
