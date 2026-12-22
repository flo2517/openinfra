// The chain's JSON-RPC, for the tenant's reads and the preflight before signing.
// Browser-safe: it uses fetch, which Node 22 and the browser both provide.
// It mirrors control-plane/internal/blockchainbridge's RPC methods.

/** A JSON-RPC error answer from the node. */
export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = "RpcError";
  }
}

/** The runtime version the tenant's encoders are built against, generated from the
 *  committed runtime metadata (sdk/metadata/runtime-version.json). */
export { SPEC_VERSION as SUPPORTED_SPEC_VERSION, TRANSACTION_VERSION as SUPPORTED_TRANSACTION_VERSION } from "./generated/runtimeVersion.generated.js";

export class RpcClient {
  private nextId = 1;

  constructor(
    readonly endpoint: string,
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
  ) {}

  async call<T>(method: string, params: unknown[]): Promise<T> {
    const id = this.nextId++;
    const response = await this.fetchImpl(this.endpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    if (!response.ok) {
      throw new Error(`${method}: HTTP ${response.status}`);
    }
    const body = (await response.json()) as {
      id?: unknown;
      result?: T;
      error?: { code: number; message: string };
    };
    if (body.id !== id) {
      throw new Error(`${method}: the answer is for request ${String(body.id)}, not ${id}`);
    }
    if (body.error) {
      throw new RpcError(body.error.code, body.error.message);
    }
    return body.result as T;
  }
}
