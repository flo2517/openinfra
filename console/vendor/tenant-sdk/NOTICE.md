# @openinfra/tenant-sdk, browser entry (vendored)

- Source: `sdk/typescript/src/browser.ts` and its imports, from PR #530 (`claude/ts-browser-safe-entry`, head f15a6c5), compiled with `tsc -p tsconfig.json` (the SDK's own build). Only the browser-safe modules are copied: browser, bytes, scale, calls and generated/.
- It imports nothing from Node (`browser-safe.test.ts` enforces that on the SDK side).
- Re-vendor by rebuilding the SDK at the pinned commit and copying the same files. Check the copy with `MANIFEST.sha256`.
