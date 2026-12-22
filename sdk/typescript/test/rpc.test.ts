// The chain reads and the preflight, against a local JSON-RPC server that
// answers with canned values. The preflight must refuse a wrong genesis or runtime.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { ss58Decode } from "../src/ss58.js";
import type { AddressInfo } from "node:net";
import { fromHex } from "../src/bytes.js";
import { finalizedAnchor, genesisHash, nextNonce, preflight, runtimeVersion } from "../src/chain.js";
import { SPEC_VERSION, TRANSACTION_VERSION } from "../src/generated/runtimeVersion.generated.js";
import { RpcClient, RpcError } from "../src/rpc.js";

const GENESIS = "0x" + "ab".repeat(32);
const HEAD = "0x" + "cd".repeat(32);

function isSS58(value: unknown): boolean {
  try {
    ss58Decode(value as string);
    return true;
  } catch {
    return false;
  }
}

function serve(answers: Record<string, unknown>): Promise<{ server: Server; url: string; seen: string[] }> {
  const seen: string[] = [];
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = JSON.parse(raw) as { id: number; method: string; params?: unknown[] };
      seen.push(body.method);
      let answer = answers[body.method];
      // A node takes the account in SS58 form and refuses anything else.
      if (body.method === "system_accountNextIndex" && !isSS58(body.params?.[0])) {
        answer = new Error("Base 58 requirement is violated");
      }
      const reply = answer instanceof Error
        ? { jsonrpc: "2.0", id: body.id, error: { code: 1010, message: answer.message } }
        : { jsonrpc: "2.0", id: body.id, result: answer };
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(reply));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({ server, url: `http://127.0.0.1:${port}/`, seen });
    });
  });
}

test("the reads return the genesis, the runtime, the nonce and the finalized anchor", async () => {
  const { server, url, seen } = await serve({
    chain_getBlockHash: GENESIS,
    state_getRuntimeVersion: { specVersion: SPEC_VERSION, transactionVersion: TRANSACTION_VERSION },
    system_accountNextIndex: 7,
    chain_getFinalizedHead: HEAD,
    chain_getHeader: { number: "0x2a" },
  });
  try {
    const rpc = new RpcClient(url);
    assert.equal(Buffer.from(await genesisHash(rpc)).toString("hex"), "ab".repeat(32));
    assert.deepEqual(await runtimeVersion(rpc), { specVersion: SPEC_VERSION, transactionVersion: TRANSACTION_VERSION });
    assert.equal(await nextNonce(rpc, "00".repeat(32)), 7n);
    const anchor = await finalizedAnchor(rpc);
    assert.equal(anchor.number, 42n);
    assert.equal(Buffer.from(anchor.hash).toString("hex"), "cd".repeat(32));
    assert.ok(seen.includes("system_accountNextIndex"));
  } finally {
    server.close();
  }
});

test("a JSON-RPC error from the node is an RpcError", async () => {
  const { server, url } = await serve({ chain_getBlockHash: new Error("no such block") });
  try {
    await assert.rejects(() => new RpcClient(url).call("chain_getBlockHash", [0]), (e: unknown) => {
      assert.ok(e instanceof RpcError);
      assert.equal(e.message, "no such block");
      return true;
    });
  } finally {
    server.close();
  }
});

test("the preflight refuses a wrong genesis and a wrong runtime, and accepts the expected pair", async () => {
  const good = await serve({
    chain_getBlockHash: GENESIS,
    state_getRuntimeVersion: { specVersion: SPEC_VERSION, transactionVersion: TRANSACTION_VERSION },
  });
  try {
    const rpc = new RpcClient(good.url);
    const result = await preflight(rpc, { genesis: fromHex("ab".repeat(32)) });
    assert.equal(result.version.specVersion, SPEC_VERSION);
    await assert.rejects(() => preflight(rpc, { genesis: fromHex("00".repeat(32)) }), /genesis/);
  } finally {
    good.server.close();
  }
  const newer = await serve({
    chain_getBlockHash: GENESIS,
    state_getRuntimeVersion: { specVersion: SPEC_VERSION + 1, transactionVersion: TRANSACTION_VERSION },
  });
  try {
    await assert.rejects(
      () => preflight(new RpcClient(newer.url), { genesis: fromHex("ab".repeat(32)) }),
      /refusing to sign/,
    );
  } finally {
    newer.server.close();
  }
});
