// Signs a tenant call and submits it (ADR-046 §1, ADR-062 Stage D). Node-only: the
// signature comes from signMessage, which uses node:crypto, so this module stays
// out of the browser entry (the browser-safe test checks that).
// Mirrors control-plane/pkg/tenantclient SubmitCall and SignAndSubmit, including the
// "already imported" rule: pool error 1013 means the same signed bytes are already in
// the pool, so it is reported as submitted with the locally computed hash.

import { blake2b256 } from "./blake2b.js";
import { toHex } from "./bytes.js";
import { finalizedAnchor, nextNonce, preflight } from "./chain.js";
import { signMessage, publicKeyFromSeed } from "./envelope.js";
import { buildSignedExtrinsic, signingPayload } from "./extrinsic.js";
import { RpcClient, RpcError } from "./rpc.js";

/** The JSON-RPC code the transaction pool returns for an extrinsic it already holds. */
export const POOL_ALREADY_IMPORTED = 1013;

export interface SubmitOptions {
  /** The genesis hash the caller expects (32 bytes). Signing refuses any other chain. */
  expectedGenesis: Uint8Array;
}

/**
 * Checks the chain (genesis, runtime), signs the call with the tenant's key, and
 * submits the extrinsic. Returns the extrinsic hash as 0x-hex. It does not wait for
 * finality: the caller checks the state it wants at the finalized head.
 */
export async function submitCall(rpc: RpcClient, seed: Uint8Array, call: Uint8Array, opts: SubmitOptions): Promise<string> {
  const { version } = await preflight(rpc, { genesis: opts.expectedGenesis });
  const account = publicKeyFromSeed(seed);
  const nonce = await nextNonce(rpc, toHex(account));
  const anchor = await finalizedAnchor(rpc);
  const payload = signingPayload(call, nonce, version, opts.expectedGenesis, anchor);
  const signature = signMessage(seed, payload);
  const extrinsic = buildSignedExtrinsic(account, call, nonce, signature, anchor);
  try {
    return await rpc.call<string>("author_submitExtrinsic", ["0x" + toHex(extrinsic)]);
  } catch (err) {
    if (err instanceof RpcError && err.code === POOL_ALREADY_IMPORTED) {
      return "0x" + toHex(blake2b256(extrinsic));
    }
    throw err;
  }
}
