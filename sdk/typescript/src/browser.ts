// The browser-safe entry point (`@openinfra/tenant-sdk/browser`). It holds the
// call encoders only. It imports nothing from Node: no node:* module, no Buffer,
// no process. The test browser-safe.test.ts fails if that changes.
//
// Signing (Ed25519, the envelope digest) and the HKDF salt use Node's crypto,
// so they live in the main entry point, index.ts.

export { toHex, fromHex, concat } from "./bytes.js";
export { compact } from "./scale.js";
export {
  encodeRequestCompletion,
  encodeScheduleWorkload,
  type ScheduleParams,
  LOCATOR_LEN,
  MAX_DELIVERY_LOCATORS,
} from "./calls.js";
