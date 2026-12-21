# OpenInfra console (stage C0, read-only)

Part of ADR-063 (issue #347). This slice reads finalized chain heads through an
in-browser light client. It signs nothing and holds no key material.

- `src/chain-status.js`: pure status view-model (tested).
- `src/light-client.js`: smoldot wrapper, unmodified and exactly pinned (`smoldot` 3.10.1, ADR-063 decision Q6 option A).
- `app.js`, `index.html`: the page. It needs `chain-spec.json` next to it.

Not yet done (later slices or release steps):

- Vendoring the smoldot browser bundle into the release tree (ADR-063 §7). Until then the import map points at a missing `vendor/smoldot/index.js`, so the page does not run.
- The offer catalogue and provider views need SCALE decoding of `pallet-resource-market` storage. They are not in this slice.
- Not wired into CI. `npm test` runs the pure tests and the sink guard.

Run tests: `npm ci && npm test`.
