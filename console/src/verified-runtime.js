// The runtime versions the console's decoders were checked against (ADR-063 §5).
// The runtime version the repo declares (sdk/metadata/runtime-version.json, checked by CI
// against the runtime source) must be in this list; console/test/runtime-spec.test.js enforces that.
// The page shows no amount, count or lease field unless the chain's spec_version
// is in this list, and says so instead.
// Spec 38 (ADR-054) added the GPU fields to an offer and to schedule_workload. The
// decoders and the vendored encoder follow that layout only, so an older chain is
// not verified: an older entry would show wrong offers and prepare wrong calls.
// Specs 39 to 50 change none of the calls and storage that the console reads.
export const VERIFIED_SPEC_VERSIONS = Object.freeze([38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50]);

// checkRuntime reads the chain's spec_version and reports whether it is verified.
export async function checkRuntime(rpc) {
  const version = await rpc('state_getRuntimeVersion', []);
  const specVersion = version && version.specVersion;
  if (!Number.isInteger(specVersion)) throw new Error('the chain did not report a spec_version');
  return { specVersion, verified: VERIFIED_SPEC_VERSIONS.includes(specVersion) };
}
