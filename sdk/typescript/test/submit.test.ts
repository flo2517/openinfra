// submitCall against a local JSON-RPC server. The server answers the chain reads with
// canned values and records what is submitted. The tests check the submitted bytes,
// the signature, the refusals before signing, and the pool-already-imported rule.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fromHex, toHex } from "../src/bytes.js";
import { blake2b256 } from "../src/blake2b.js";
import { buildSignedExtrinsic, signingPayload } from "../src/extrinsic.js";
import { publicKeyFromSeed, signMessage } from "../src/envelope.js";
import { SPEC_VERSION, TRANSACTION_VERSION } from "../src/generated/runtimeVersion.generated.js";
import { RpcClient } from "../src/rpc.js";
import { submitCall } from "../src/submit.js";
import { ss58Decode } from "../src/ss58.js";

const GENESIS = "ab".repeat(32);
const HEAD = "cd".repeat(32);
const SEED = fromHex("40".repeat(32));
const CALL = fromHex("0c020700000000000000"); // request_completion(7)

/** Accepts only the signer's account in SS58 form, as a node does. */
function acceptsAccount(address: unknown): boolean {
  try {
    return toHex(ss58Decode(address as string)) === toHex(publicKeyFromSeed(SEED));
  } catch {
    return false;
  }
}

interface Answers {
  specVersion?: number;
  transactionVersion?: number;
  genesis?: string;
  submitError?: { code: number; message: string };
}

function serve(answers: Answers): Promise<{ server: Server; url: string; submitted: string[] }> {
  const submitted: string[] = [];
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = JSON.parse(raw) as { id: number; method: string; params: unknown[] };
      let reply: unknown;
      switch (body.method) {
        case "chain_getBlockHash": reply = answers.genesis ?? "0x" + GENESIS; break;
        case "state_getRuntimeVersion":
          reply = { specVersion: answers.specVersion ?? SPEC_VERSION, transactionVersion: answers.transactionVersion ?? TRANSACTION_VERSION };
          break;
        case "system_accountNextIndex":
          if (!acceptsAccount(body.params[0])) {
            res.setHeader("content-type", "application/json");
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: { code: -32602, message: "Base 58 requirement is violated" } }));
            return;
          }
          reply = 5;
          break;
        case "chain_getFinalizedHead": reply = "0x" + HEAD; break;
        case "chain_getHeader": reply = { number: "0x2a" }; break;
        case "author_submitExtrinsic":
          submitted.push(body.params[0] as string);
          if (answers.submitError) {
            res.setHeader("content-type", "application/json");
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: answers.submitError }));
            return;
          }
          reply = "0x" + "ee".repeat(32);
          break;
        default: reply = null;
      }
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: reply }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({ server, url: `http://127.0.0.1:${port}/`, submitted });
    });
  });
}

const EXPECTED = { expectedGenesis: fromHex(GENESIS) };
const ANCHOR = { number: 42n, hash: fromHex(HEAD) };

test("the submitted extrinsic is the signed call, and its signature verifies", async () => {
  const { server, url, submitted } = await serve({});
  try {
    const hash = await submitCall(new RpcClient(url), SEED, CALL, EXPECTED);
    assert.equal(hash, "0x" + "ee".repeat(32));
    assert.equal(submitted.length, 1);
    const version = { specVersion: SPEC_VERSION, transactionVersion: TRANSACTION_VERSION };
    const payload = signingPayload(CALL, 5n, version, fromHex(GENESIS), ANCHOR);
    const expected = buildSignedExtrinsic(publicKeyFromSeed(SEED), CALL, 5n, signMessage(SEED, payload), ANCHOR);
    assert.equal(submitted[0], "0x" + toHex(expected));
    // The signature inside the submitted bytes must verify, with the tenant's key,
    // over the signing payload. Locate it after the version, signer and separator bytes.
    const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(publicKeyFromSeed(SEED))]);
    const submittedBytes = Buffer.from(fromHex(submitted[0].slice(2)));
    const marker = Buffer.concat([Buffer.from([0x84, 0x00]), Buffer.from(publicKeyFromSeed(SEED)), Buffer.from([0x00])]);
    const at = submittedBytes.indexOf(marker);
    assert.ok(at >= 0, "the signer is in the extrinsic");
    const onWire = submittedBytes.subarray(at + marker.length, at + marker.length + 64);
    assert.ok(cryptoVerify(null, Buffer.from(payload), createPublicKey({ key: spki, format: "der", type: "spki" }), onWire));
  } finally {
    server.close();
  }
});

test("a chain on another genesis is refused before anything is signed or submitted", async () => {
  const { server, url, submitted } = await serve({ genesis: "0x" + "00".repeat(32) });
  try {
    await assert.rejects(() => submitCall(new RpcClient(url), SEED, CALL, EXPECTED), /genesis/);
    assert.equal(submitted.length, 0);
  } finally {
    server.close();
  }
});

test("a runtime other than the pinned pair is refused before anything is submitted", async () => {
  const { server, url, submitted } = await serve({ specVersion: SPEC_VERSION + 1 });
  try {
    await assert.rejects(() => submitCall(new RpcClient(url), SEED, CALL, EXPECTED), /refusing to sign/);
    assert.equal(submitted.length, 0);
  } finally {
    server.close();
  }
});

test("pool error 1013 is reported as submitted, with the locally computed hash", async () => {
  const { server, url, submitted } = await serve({ submitError: { code: 1013, message: "already imported" } });
  try {
    const hash = await submitCall(new RpcClient(url), SEED, CALL, EXPECTED);
    assert.equal(submitted.length, 1);
    assert.equal(hash, "0x" + toHex(blake2b256(fromHex(submitted[0].slice(2)))));
  } finally {
    server.close();
  }
});

test("any other submission error is raised", async () => {
  const { server, url } = await serve({ submitError: { code: 1010, message: "invalid transaction" } });
  try {
    await assert.rejects(() => submitCall(new RpcClient(url), SEED, CALL, EXPECTED), /invalid transaction/);
  } finally {
    server.close();
  }
});
