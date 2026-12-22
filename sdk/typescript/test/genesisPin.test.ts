// The genesis pin (EF4): first use, later uses, accept, named genesis, and the guard on
// signing functions. The guard reads the SDK's own sources with the TypeScript parser.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { toHex } from "../src/bytes.js";
import { GenesisPinError, pinPath, readPin, resolveGenesis, writePin } from "../src/genesisPin.js";
import type { RpcClient } from "../src/rpc.js";

const GENESIS_A = new Uint8Array(32).fill(0xaa);
const GENESIS_B = new Uint8Array(32).fill(0xbb);
const here = dirname(fileURLToPath(import.meta.url));

function chain(genesis: Uint8Array): RpcClient {
  return { call: async () => `0x${toHex(genesis)}` } as unknown as RpcClient;
}

function wallet(): string {
  return join(mkdtempSync(join(tmpdir(), "genesis-pin-")), "tenant.key");
}

const quiet = { warn: () => {}, env: {} as Record<string, string> };

test("first use stores the node's genesis 0600 and reports it", async () => {
  const path = wallet();
  const messages: string[] = [];
  const got = await resolveGenesis(chain(GENESIS_A), path, { env: {}, warn: (m) => messages.push(m) });
  assert.equal(toHex(got), toHex(GENESIS_A));
  assert.equal(toHex(readPin(path)!), toHex(GENESIS_A));
  assert.equal(statSync(pinPath(path)).mode & 0o777, 0o600);
  assert.match(messages[0], /pinned/);
});

test("later uses pass on the same chain and refuse another", async () => {
  const path = wallet();
  await resolveGenesis(chain(GENESIS_A), path, quiet);
  assert.equal(toHex(await resolveGenesis(chain(GENESIS_A), path, quiet)), toHex(GENESIS_A));
  await assert.rejects(resolveGenesis(chain(GENESIS_B), path, quiet), GenesisPinError);
});

test("accept re-pins the wallet on purpose", async () => {
  const path = wallet();
  await resolveGenesis(chain(GENESIS_A), path, quiet);
  const got = await resolveGenesis(chain(GENESIS_B), path, { ...quiet, accept: true });
  assert.equal(toHex(got), toHex(GENESIS_B));
  assert.equal(toHex(readPin(path)!), toHex(GENESIS_B));
});

test("a named genesis must be the node's, and must match the pin without accept", async () => {
  const path = wallet();
  await assert.rejects(resolveGenesis(chain(GENESIS_A), path, { ...quiet, explicit: toHex(GENESIS_B) }), GenesisPinError);
  await resolveGenesis(chain(GENESIS_A), path, quiet);
  await assert.rejects(resolveGenesis(chain(GENESIS_B), path, { ...quiet, explicit: toHex(GENESIS_B) }), GenesisPinError);
  const same = await resolveGenesis(chain(GENESIS_A), path, { ...quiet, explicit: `0x${toHex(GENESIS_A)}` });
  assert.equal(toHex(same), toHex(GENESIS_A));
});

test("OPENINFRA_GENESIS names the genesis like the argument does", async () => {
  const path = wallet();
  await assert.rejects(
    resolveGenesis(chain(GENESIS_A), path, { ...quiet, env: { OPENINFRA_GENESIS: toHex(GENESIS_B) } }),
    GenesisPinError,
  );
  await assert.rejects(
    resolveGenesis(chain(GENESIS_A), path, { ...quiet, explicit: toHex(GENESIS_A), env: { OPENINFRA_GENESIS: toHex(GENESIS_B) } }),
    /different genesis hashes/,
  );
});

test("a corrupt pin is refused loudly", async () => {
  const path = wallet();
  writePin(path, GENESIS_A);
  const { writeFileSync } = await import("node:fs");
  writeFileSync(pinPath(path), "not a genesis\n");
  await assert.rejects(resolveGenesis(chain(GENESIS_A), path, quiet), /delete .* to pin again/);
});

// The guard: every function in the SDK that calls a signing primitive must take a genesis
// value from its caller or resolve one through resolveGenesis.
const SIGNING = new Set(["submitCall", "signEnvelope"]);
const GUARDS = new Set(["resolveGenesis"]);
const GENESIS_PARAMS = new Set(["genesis", "expectedGenesis"]);

function signersWithoutAGenesis(fileName: string, text: string): string[] {
  const file = ts.createSourceFile(fileName, text, ts.ScriptTarget.ES2022, true);
  const flagged: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.body && node.name) {
      const calls = new Set<string>();
      const walk = (n: ts.Node): void => {
        if (ts.isCallExpression(n)) {
          if (ts.isIdentifier(n.expression)) calls.add(n.expression.text);
          if (ts.isPropertyAccessExpression(n.expression)) calls.add(n.expression.name.text);
        }
        ts.forEachChild(n, walk);
      };
      walk(node.body);
      const signs = [...calls].some((c) => SIGNING.has(c));
      const guarded = [...calls].some((c) => GUARDS.has(c));
      const params = node.parameters.map((p) => (ts.isIdentifier(p.name) ? p.name.text : ""));
      if (signs && !guarded && !params.some((p) => GENESIS_PARAMS.has(p))) {
        flagged.push(`${fileName}:${node.name.text}`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return flagged;
}

test("every signing function in the SDK takes or resolves a genesis", () => {
  const src = join(here, "..", "..", "src");
  const offenders = readdirSync(src)
    .filter((f) => f.endsWith(".ts"))
    .flatMap((f) => signersWithoutAGenesis(f, readFileSync(join(src, f), "utf8")));
  assert.deepEqual(offenders, []);
});

test("the guard flags a signer that takes no genesis", () => {
  const sample = "export function ship(rpc, seed, call) { return submitCall(rpc, seed, call, {}); }\n" +
    "export function ok(rpc, seed, call, expectedGenesis) { return submitCall(rpc, seed, call, {}); }\n";
  assert.deepEqual(signersWithoutAGenesis("sample.ts", sample), ["sample.ts:ship"]);
});

test("writePin is atomic and private: no temporary file is left behind", () => {
  const path = wallet();
  writePin(path, GENESIS_A);
  writePin(path, GENESIS_B);
  const leftovers = readdirSync(dirname(path)).filter((name) => name.includes(".tmp-"));
  assert.deepEqual(leftovers, []);
  assert.equal(statSync(pinPath(path)).mode & 0o777, 0o600);
  assert.equal(toHex(readPin(path)!), toHex(GENESIS_B));
});
