# smoldot (vendored, browser build)

- Package: `smoldot` 3.10.1, exact pin in `console/package.json` and `console/package-lock.json`.
- Upstream: https://github.com/smol-dot/smoldot (npm tarball, `git+https://github.com/paritytech/smoldot.git`).
- Licence: `GPL-3.0-or-later WITH Classpath-exception-2.0` (the identifier in the package's `package.json`). The `LICENSE` file beside this notice is the upstream GPL-3.0 text. The Classpath exception keeps this console's own code under its own licence, as the same exception does for `provider-agent/crates/agent-chain` (ADR-044, issue #276 item 2).
- Contents: the browser entry and its `internals/`, `bytecode-browser.js` (embedded wasm), and the worker. Node and Deno entries are not vendored.
- Not modified. Each file's sha256 is listed in `MANIFEST.sha256`, and the tree was copied byte-for-byte from the npm tarball.
- Any change to these files is a modification and needs the separate licence decision (ADR-063 Q6, ADR-050 Q3). Re-vendor by repeating the copy, then regenerate `MANIFEST.sha256`.
