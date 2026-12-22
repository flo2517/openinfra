// Browser light client for stage C0 (ADR-063 §4, decision Q6 option A).
// Uses the unmodified, exactly pinned smoldot package (vendored under
// vendor/smoldot, see its NOTICE.md). Read-only: it sends JSON-RPC requests and
// subscriptions, never extrinsics, and holds no key material.
//
// Connection: WebSocket bootnodes only (TCP is forbidden in a browser). The
// bootnode origins are whatever the chain spec names; the page's connect-src
// must list them (see config/bootnodes.json and index.html).

import * as smoldot from 'smoldot';
import { parseFinalizedHeader } from './chain-status.js';

const REQUEST_TIMEOUT_MS = 15_000; // every request is bounded (ADR-063 §4)

// connectChain opens a chain and returns { request, stop }.
// request(method, params) resolves with `result` or rejects with an Error. It
// waits for the chain to be ready and times out after REQUEST_TIMEOUT_MS.
// onNotification(message) receives subscription notifications (no id, has method).
// onError(message) reports connection failures.
// onLog({ level, target, message }) receives smoldot's own logs (1 error .. 5 trace).
// They are the only view into peer dialling and sync, so the live check records them.
export function connectChain({ chainSpec, onNotification, onError, onLog = () => {} }) {
  const client = smoldot.start({
    forbidTcp: true,
    logCallback: (level, target, message) => {
      if (level <= 4) onLog({ level, target, message: String(message) });
    },
  });
  const pending = new Map();
  let nextId = 1;
  let stopped = false;
  let chain = null;

  const failAll = (message) => {
    for (const [, entry] of pending) {
      clearTimeout(entry.timer);
      entry.reject(new Error(message));
    }
    pending.clear();
  };

  // handle takes one reply or notification from the chain and settles or forwards it.
  const handle = (raw) => {
    let message;
    try {
      message = JSON.parse(raw);
    } catch {
      onError('réponse non JSON du client léger');
      return;
    }
    if (message.id !== undefined && pending.has(message.id)) {
      const entry = pending.get(message.id);
      pending.delete(message.id);
      clearTimeout(entry.timer);
      if (message.error) entry.reject(new Error('erreur RPC : ' + String(message.error.message || 'inconnue')));
      else entry.resolve(message.result);
      return;
    }
    if (message.method) onNotification(message);
  };

  // smoldot 3.x has no response callback: addChain ignores a jsonRpcCallback option,
  // and replies and notifications are only handed out by nextJsonRpcResponse(). So
  // this loop pulls them until the chain is removed or the client stops.
  const pump = async (current) => {
    for (;;) {
      let raw;
      try {
        raw = await current.nextJsonRpcResponse();
      } catch (error) {
        if (!stopped) {
          onError('client léger arrêté : ' + error.message);
          failAll('chaîne indisponible');
        }
        return;
      }
      if (stopped) return;
      handle(raw);
    }
  };

  const ready = client
    .addChain({ chainSpec })
    .then((created) => {
      if (stopped) {
        created.remove();
        throw new Error('arrêté');
      }
      chain = created;
      pump(created);
      return created;
    });

  ready.catch((error) => {
    if (!stopped) {
      onError('impossible d’ajouter la chaîne : ' + error.message);
      failAll('chaîne indisponible');
    }
  });

  return {
    request(method, params) {
      return ready.then(
        () =>
          new Promise((resolve, reject) => {
            const id = nextId++;
            const timer = setTimeout(() => {
              pending.delete(id);
              reject(new Error(`délai dépassé pour ${method}`));
            }, REQUEST_TIMEOUT_MS);
            pending.set(id, { resolve, reject, timer });
            chain.sendJsonRpc(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
          }),
      );
    },
    stop() {
      stopped = true;
      failAll('arrêté');
      if (chain) {
        try {
          chain.remove();
        } catch {
          // already removed
        }
      }
      client.terminate().catch(() => {});
    },
  };
}

// startFinalizedHeadWatch keeps the status line fed: subscribes to finalized heads
// and calls onHead({ number, seenAtMs }) for each well-formed one. Returns a stop().
export function startFinalizedHeadWatch({ chainSpec, onHead, onError, onLog, now = () => Date.now() }) {
  const connection = connectChain({
    chainSpec,
    onError,
    onLog,
    onNotification: (message) => {
      if (message.method !== 'chain_finalizedHead') return;
      const head = parseFinalizedHeader(message.params && message.params.result);
      if (!head) {
        onError('en-tête finalisé mal formé ignoré');
        return;
      }
      onHead({ number: head.number, seenAtMs: now() });
    },
  });
  connection.request('chain_subscribeFinalizedHeads', []).catch((error) => onError(error.message));
  return connection.stop;
}
