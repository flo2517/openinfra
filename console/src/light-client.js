// Browser light client for stage C0 (ADR-063 §4, decision Q6 option A).
// Uses the unmodified, exactly pinned smoldot package (vendored under
// vendor/smoldot, see its NOTICE.md). Only finalized heads are read.
// This module never signs anything and holds no key material.
//
// Connection: WebSocket bootnodes only (TCP is forbidden in a browser).
// The chain spec is passed in, so the release decides which network it reads.

import * as smoldot from 'smoldot';
import { parseFinalizedHeader } from './chain-status.js';

// startFinalizedHeadWatch connects to the chain and calls onHead({ number, seenAtMs })
// for every finalized head it can parse, and onError(message) for failures.
// It returns a stop() function. smoldot 3.x returns promises from addChain and
// terminate, so every failure path is handled on the promise.
export function startFinalizedHeadWatch({ chainSpec, onHead, onError, now = () => Date.now() }) {
  const client = smoldot.start({
    forbidTcp: true,
    logCallback: () => {},
  });
  const subscribeRequestId = 1;
  let stopped = false;
  let chain = null;

  client
    .addChain({
      chainSpec,
      jsonRpcCallback: (message) => {
        if (stopped) return;
        let parsed;
        try {
          parsed = JSON.parse(message);
        } catch {
          onError('réponse non JSON du client léger');
          return;
        }
        if (parsed.error) {
          onError('erreur RPC : ' + String(parsed.error.message || 'inconnue'));
          return;
        }
        if (parsed.id === subscribeRequestId) return; // subscription id, nothing to show yet
        if (parsed.method !== 'chain_finalizedHead') return;
        const head = parseFinalizedHeader(parsed.params && parsed.params.result);
        if (!head) {
          onError('en-tête finalisé mal formé ignoré');
          return;
        }
        onHead({ number: head.number, seenAtMs: now() });
      },
    })
    .then((created) => {
      if (stopped) {
        created.remove();
        return;
      }
      chain = created;
      chain.sendJsonRpc(JSON.stringify({ jsonrpc: '2.0', id: subscribeRequestId, method: 'chain_subscribeFinalizedHeads', params: [] }));
    })
    .catch((error) => {
      if (!stopped) onError('impossible d’ajouter la chaîne : ' + error.message);
    });

  return () => {
    stopped = true;
    if (chain) {
      try {
        chain.remove();
      } catch {
        // already removed
      }
    }
    client.terminate().catch(() => {});
  };
}
