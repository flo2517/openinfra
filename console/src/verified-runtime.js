// The runtime versions the console's decoders were checked against (ADR-063 §5).
// The layout check in CI (sdk/metadata/storage-layout.json, from the runtime
// metadata and source) must list the same spec_version; a test enforces that.
// The page shows no amount, count or lease field unless the chain's spec_version
// is in this list, and says so instead.
export const VERIFIED_SPEC_VERSIONS = Object.freeze([36, 37]);

// checkRuntime reads the chain's spec_version and reports whether it is verified.
export async function checkRuntime(rpc) {
  const version = await rpc('state_getRuntimeVersion', []);
  const specVersion = version && version.specVersion;
  if (!Number.isInteger(specVersion)) throw new Error('the chain did not report a spec_version');
  return { specVersion, verified: VERIFIED_SPEC_VERSIONS.includes(specVersion) };
}
