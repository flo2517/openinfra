// OpenInfra tenant SDK for TypeScript (ADR-062 Stage D). It mirrors the Go
// tenant client's encoders and signing, and is checked against the same
// vectors (sdk/vectors/tenant-vectors.json). Its only runtime dependency, @noble/post-quantum, is used by the experimental HPKE entry point alone.

export { compact } from "./scale.js";
export { toHex, fromHex } from "./bytes.js";
export { meteringSignedBytes, type MeteringStatement } from "./metering.js";
export {
  encodeRequestCompletion,
  encodeScheduleWorkload,
  type ScheduleParams,
  LOCATOR_LEN,
  MAX_DELIVERY_LOCATORS,
} from "./calls.js";
export { envelopeDigest, signEnvelope, signMessage, publicKeyFromSeed, DOMAIN_PREFIX, SCHEME_ED25519 } from "./envelope.js";
export { blake2b256 } from "./blake2b.js";
export { encodeMortalEra, signingPayload, buildSignedExtrinsic, RUNTIME_EXTRINSIC_VERSION, type EraAnchor, type RuntimeVersion } from "./extrinsic.js";
export { deriveSpecSalt, SALT_INFO_PREFIX } from "./salt.js";
