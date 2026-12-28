// bam.js: the JavaScript client for the Bam protocol's actor auth, for the browser and for Node.
//
// Everything here uses WebCrypto and fetch only. Key stores that need more are separate modules:
// bam-protocol/browser (IndexedDB) and bam-protocol/node (a key file).
export { ActorClient, BamError } from './client.js';
export { MemoryActorKeyStore, canonicalSpki, fingerprintOf, publicKeyPem, verify } from './keys.js';
export { ProofSigner, SIGNATURE_HEADER, ALGORITHM_HEADER, TIMESTAMP_HEADER, NONCE_HEADER, ALGORITHM, PROOF_VERSION_HEADER } from './proof.js';
export { clientToken, decodeToken, encodeToken, verifyToken } from './token.js';
export { FetchTransport, IncompleteAnswerError, Response } from './transport.js';
export {
  KNOWN_VERSIONS, VERSION, VERSION_2, bodyDigest, canonicalOrigin, compose, isOriginForm, isWellFormedNonce, splitTarget,
  tryCanonicalOrigin,
} from './canonical.js';
export {
  b64Decode, b64Encode, b64urlDecode, b64urlEncode, bodyBytes, derToRaw, fromHex, rawToDer, strictB64urlDecode, toHex, utf8,
} from './encoding.js';
export {
  CHAIN_REF_OID, CONTENT_TAG, ContentSignatureError, ENVELOPE_MAGIC, INLINE_PREFIX, MALFORMED_CERTIFICATE, MAXIMUM_ENVELOPE_BYTES,
  MAXIMUM_PART_BYTES, MAXIMUM_RECEIPTS, RULES_NOT_PORTED, Refusal, chainRefOf, decodeChainRef, decodeEnvelope, decodePayload, encodePayload,
  isCanonicalSignature, isMediaType, readCertificate, readInline, verifyContent, verifyInline,
} from './content-signature.js';
export {
  ACCOUNT_KEY_MAGIC, ACCOUNT_KEY_MAXIMUM_ENTRIES, ACCOUNT_KEY_MAXIMUM_ENVELOPE_BYTES, ACCOUNT_KEY_MAXIMUM_PART_BYTES, ACCOUNT_KEY_TAG,
  AccountKeyCodecError, AccountKeyRefusal, AccountKeyState, ChainRefResolution, LEVELS, MAXIMUM_NAME_LENGTH, SignatureKind,
  accountKeyChainOptions, canonicalizeSignature, decodeAccountKeyEntry, decodeAccountKeyEnvelope, encodeAccountKeyEntry,
  encodeAccountKeyEnvelope, envelopeHash, verifyAccountKeyChain, wholeNumber,
} from './account-key-chain.js';
export {
  RelyingPartyPolicy, TYPE_CREATE, TYPE_GET, challengeFor, isSupportedRecoveryKey, readAssertionAuthenticatorData, readClientData,
  recoveryPublicKey, rpTag,
} from './webauthn.js';
export { AccountKeyChainPush, AccountKeyPushResult } from './account-key-push.js';
export {
  MAXIMUM_DOCUMENT_DEPTH, RepositoryLevel, decodeKeyHistory, encodeKeyHistory, keyHistoryAgrees, projectKeyHistory,
} from './key-history.js';
export { KeyHistoryReader, KeyHistoryReaderOptions, LookupRefusal, MAXIMUM_FETCH_TIMEOUT, MAXIMUM_REPLAY_INTERVAL } from './key-history-reader.js';
export {
  CLIENT_STATEMENT_HEADER, CLIENT_STATEMENT_TAG, ClientStatementMemory, ClientStatementRefusal, FUTURE_LIMIT_SECONDS,
  VerifiedClientStatement, isVerifiedClientStatement, pageStatementMemory, readHostKeys, verifyClientStatement,
} from './client-statement.js';
export {
  DESCRIPTION_FORMAT, RESERVED_NAMES, ServiceDescriptionRefusal, WIRE_FORMAT, WIRE_FORMAT_HEADER, createServiceClient,
  isUsableName, loadServiceClient, serviceClientInfo,
} from './service-client.js';
