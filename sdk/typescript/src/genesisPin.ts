// The chain genesis a wallet signs for (audit #341, EF4), for SDK callers.
//
// The chain's identity comes from the RPC node. A tenant pointed at the wrong node
// would sign for another network without noticing, so a signing call takes its genesis
// from resolveGenesis:
//   - an explicit genesis (or the OPENINFRA_GENESIS environment variable) must be the
//     one the node reports;
//   - otherwise the wallet's pin, <wallet>.genesis next to the wallet file, decides.
//     The first use stores the node's genesis and reports it through warn; later uses
//     refuse a node that reports another genesis;
//   - accept: true re-pins the wallet to the genesis the node reports, on purpose.
// Mirrors control-plane/cmd/tenantctl (genesis_pin.go) and sdk/python/tenant_sdk/genesis_pin.py.

import { randomBytes } from "node:crypto";
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { toHex } from "./bytes.js";
import { genesisHash } from "./chain.js";
import type { RpcClient } from "./rpc.js";

export const GENESIS_ENV = "OPENINFRA_GENESIS";

export class GenesisPinError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GenesisPinError";
  }
}

export interface ResolveGenesisOptions {
  /** A genesis the caller names (--genesis in the CLI). The node must report it. */
  explicit?: string;
  /** Re-pin the wallet to the genesis the node reports. */
  accept?: boolean;
  /** The environment to read OPENINFRA_GENESIS from. Defaults to process.env. */
  env?: Record<string, string | undefined>;
  /** Receives one line when the wallet is pinned for the first time (or re-pinned). */
  warn?: (message: string) => void;
}

export function pinPath(walletPath: string): string {
  return `${walletPath}.genesis`;
}

function parse(text: string, what: string): Uint8Array {
  const raw = text.trim().replace(/^0x/, "");
  if (raw.length !== 64 || !/^[0-9a-fA-F]+$/.test(raw)) {
    throw new GenesisPinError(`${what} must be 32 bytes of hex`);
  }
  return Uint8Array.from(Buffer.from(raw, "hex"));
}

/** The wallet's pinned genesis, or undefined when it has none yet. */
export function readPin(walletPath: string): Uint8Array | undefined {
  const path = pinPath(walletPath);
  if (!existsSync(path)) {
    return undefined;
  }
  try {
    return parse(readFileSync(path, "utf8"), path);
  } catch (err) {
    throw new GenesisPinError(`${(err as Error).message}; delete ${path} to pin again`);
  }
}

/** Stores the pin 0600, next to the wallet. */
export function writePin(walletPath: string, genesis: Uint8Array): void {
  if (genesis.length !== 32) {
    throw new GenesisPinError("a genesis pin is 32 bytes");
  }
  const path = pinPath(walletPath);
  // Atomic: a temporary file in the same folder, mode 0600, synced, then renamed.
  const tmp = `${path}.tmp-${randomBytes(6).toString("hex")}`;
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, `${toHex(genesis)}\n`);
    fsyncSync(fd);
    closeSync(fd);
    renameSync(tmp, path);
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      // already closed
    }
    try {
      unlinkSync(tmp);
    } catch {
      // nothing to remove
    }
    throw err;
  }
}

function explicitGenesis(explicit: string | undefined, env: Record<string, string | undefined>): Uint8Array | undefined {
  const named = (explicit ?? "").trim();
  const fromEnv = (env[GENESIS_ENV] ?? "").trim();
  if (named && fromEnv && toHex(parse(named, "--genesis")) !== toHex(parse(fromEnv, GENESIS_ENV))) {
    throw new GenesisPinError(`the genesis argument and ${GENESIS_ENV} name different genesis hashes`);
  }
  const chosen = named || fromEnv;
  return chosen ? parse(chosen, "the genesis") : undefined;
}

/**
 * The genesis a signature for this wallet binds, checked against the node.
 * Throws GenesisPinError when the node, the named genesis and the wallet's pin disagree.
 * The result is the value to pass to submitCall and signEnvelope.
 */
export async function resolveGenesis(
  rpc: RpcClient,
  walletPath: string,
  opts: ResolveGenesisOptions = {},
): Promise<Uint8Array> {
  const env = opts.env ?? process.env;
  const warn = opts.warn ?? ((message: string) => console.error(message));
  const node = await genesisHash(rpc);
  const named = explicitGenesis(opts.explicit, env);
  if (named && toHex(node) !== toHex(named)) {
    throw new GenesisPinError(`the node reports genesis ${toHex(node)}, but the call names ${toHex(named)}: refusing to sign`);
  }
  const stored = readPin(walletPath);
  if (stored && named && toHex(stored) !== toHex(named) && !opts.accept) {
    throw new GenesisPinError(
      `the wallet is pinned to genesis ${toHex(stored)} but the call names ${toHex(named)}: refusing to sign (accept re-pins the wallet)`,
    );
  }
  let want: Uint8Array = node;
  if (opts.accept) {
    want = node;
  } else if (named) {
    want = named;
  } else if (stored) {
    want = stored;
  }
  if (toHex(node) !== toHex(want)) {
    throw new GenesisPinError(
      `the node reports genesis ${toHex(node)}, the wallet is pinned to ${toHex(want)}: refusing to sign (a tenant who means to use this network passes accept)`,
    );
  }
  if (!stored || toHex(stored) !== toHex(want)) {
    writePin(walletPath, want);
    warn(`pinned ${walletPath} to chain genesis ${toHex(want)} (later calls refuse a different one)`);
  }
  return want;
}
