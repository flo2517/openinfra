# OpenInfra console (stage C0, read-only)

Part of ADR-063 (issue #347). This slice reads finalized chain heads through an
in-browser light client. It signs nothing and holds no key material.

- `src/chain-status.js`: pure status view-model (tested).
- `src/light-client.js`: smoldot wrapper, unmodified and exactly pinned (`smoldot` 3.10.1, ADR-063 decision Q6 option A).
- `app.js`, `index.html`: the page. It needs `chain-spec.json` next to it.
- `scripts/sync-network.mjs` and `config/bootnodes.json`: the one list the CSP and the network module come from.
- `vendor/smoldot/`: the unmodified browser build of smoldot 3.10.1, with `NOTICE.md`, `LICENSE` and `MANIFEST.sha256` (ADR-063 §7).

Not yet done (later slices or release steps):

- The offer catalogue and provider views need SCALE decoding of `pallet-resource-market` storage. They are not in this slice.
- CI runs `npm test` in the `console` job of `.github/workflows/ci.yml` (the pure tests and the sink guard).

Run tests: `npm ci && npm test`.

## Configuring a network

The bootnode list is the only input. Edit `config/bootnodes.json` (an array of
exact `wss://host[:port]` origins, no wildcards and no paths), then run:

```
node scripts/sync-network.mjs
```

The script rewrites the CSP `connect-src` between the `sync-network` markers in
`index.html`, and regenerates `src/network-config.js`. Never edit those by hand.
`npm test` fails if they drift (`node scripts/sync-network.mjs --check` does the
same check on its own). With an empty list the page says that no network is
configured and does not connect.
