// Chain reads the tenant needs before it signs: the genesis hash, the runtime
// version, the account's next nonce and the era anchor (the finalized head).
// Browser-safe. Each read is a JSON-RPC call through RpcClient.

import { ss58Encode } from "./ss58.js";
import { fromHex, toHex } from "./bytes.js";
import { RpcClient, SUPPORTED_SPEC_VERSION, SUPPORTED_TRANSACTION_VERSION } from "./rpc.js";

export interface RuntimeVersion {
  specVersion: number;
  transactionVersion: number;
}

export interface Anchor {
  number: bigint;
  hash: Uint8Array;
}

function hash32(value: string, what: string): Uint8Array {
  const bytes = fromHex(value.replace(/^0x/, ""));
  if (bytes.length !== 32) {
    throw new RangeError(`${what} is ${bytes.length} bytes, expected 32`);
  }
  return bytes;
}

export async function genesisHash(rpc: RpcClient): Promise<Uint8Array> {
  return hash32(await rpc.call<string>("chain_getBlockHash", [0]), "the genesis hash");
}

export async function runtimeVersion(rpc: RpcClient): Promise<RuntimeVersion> {
  const v = await rpc.call<{ specVersion: number; transactionVersion: number }>("state_getRuntimeVersion", []);
  return { specVersion: v.specVersion, transactionVersion: v.transactionVersion };
}

/** The pool's next index for the account (counting transactions still pending). A node takes the account in SS58 form. */
export async function nextNonce(rpc: RpcClient, accountHex: string): Promise<bigint> {
  return BigInt(await rpc.call<number>("system_accountNextIndex", [ss58Encode(Buffer.from(accountHex, "hex"))]));
}

/** The finalized head as an era anchor: its number and its hash. */
export async function finalizedAnchor(rpc: RpcClient): Promise<Anchor> {
  const head = await rpc.call<string>("chain_getFinalizedHead", []);
  const header = await rpc.call<{ number: string }>("chain_getHeader", [head]);
  return { number: BigInt(header.number), hash: hash32(head, "the finalized head") };
}

/**
 * The checks a signature must pass first: the chain's genesis is the one the
 * caller expects, and the runtime is the version the encoders target. A
 * mismatch throws, so nothing is signed against a chain or runtime it does not know.
 */
export async function preflight(
  rpc: RpcClient,
  expected: { genesis: Uint8Array },
): Promise<{ genesis: Uint8Array; version: RuntimeVersion }> {
  const genesis = await genesisHash(rpc);
  if (toHex(genesis) !== toHex(expected.genesis)) {
    throw new Error("the chain's genesis is not the expected one; refusing to sign");
  }
  const version = await runtimeVersion(rpc);
  if (version.specVersion !== SUPPORTED_SPEC_VERSION || version.transactionVersion !== SUPPORTED_TRANSACTION_VERSION) {
    throw new Error(
      `the runtime is spec ${version.specVersion} / tx ${version.transactionVersion}; this SDK encodes spec ${SUPPORTED_SPEC_VERSION} / tx ${SUPPORTED_TRANSACTION_VERSION}; refusing to sign`,
    );
  }
  return { genesis, version };
}
