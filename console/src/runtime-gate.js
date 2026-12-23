// The runtime gate (ADR-063 §5). Every action that decodes chain data (the lease read,
// the deploy preview, the catalogue) is enabled only while the chain's spec_version is
// one the decoders were checked against. The gate follows the runtime while the page is
// open: a change to an unknown version, or a failed read, disables the actions and
// clears the figures already on the page.
//
// Pure: the page supplies the reactions, so the rule is tested without a DOM.

export function createRuntimeGate({ onAllowedChange, onCleared }) {
  let allowed = false;
  return {
    allowed: () => allowed,
    // runtime is { specVersion, verified } from checkRuntime, or null when the read failed.
    update(runtime) {
      const next = runtime !== null && runtime.verified === true;
      if (next !== allowed) {
        allowed = next;
        onAllowedChange(next);
      }
      if (!next) onCleared();
    },
  };
}
