// The derived spec salt (ADR-045 Amendment 4). It matches
// control-plane/pkg/tenantclient DeriveSpecSalt byte for byte: HKDF-SHA256
// (RFC 5869) over the tenant seed, with an empty salt and the info
// "openinfra-spec-salt-v1\0" || genesis || u8(len) || workload_id.

import { hkdfSync } from "node:crypto";
import { concat } from "./bytes.js";

/** The domain label; its trailing NUL is part of the domain. */
export const SALT_INFO_PREFIX = "openinfra-spec-salt-v1\0";

// Lower-case 8-4-4-4-12 hex: the only spelling a salt is derived from.
const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Returns the 32-byte spec salt for workloadId under the seed on the chain with genesis. */
export function deriveSpecSalt(seed: Uint8Array, genesis: Uint8Array, workloadId: string): Uint8Array {
  if (seed.length !== 32) {
    throw new RangeError("the salt is derived from a 32-byte seed");
  }
  if (genesis.length !== 32) {
    throw new RangeError("genesis hash must be 32 bytes");
  }
  if (!CANONICAL_UUID.test(workloadId)) {
    throw new RangeError("the spec salt needs the canonical lower-case UUID");
  }
  const id = new TextEncoder().encode(workloadId);
  const info = concat(
    new TextEncoder().encode(SALT_INFO_PREFIX),
    genesis,
    Uint8Array.of(id.length),
    id,
  );
  return new Uint8Array(hkdfSync("sha256", seed, new Uint8Array(0), info, 32));
}
