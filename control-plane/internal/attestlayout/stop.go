// Package attestlayout reads the Agent's signed attestation payloads
// (ADR-039 Amendment 3, layout 2). The byte-exact layouts are locked by the
// Rust vector file; this package reads the same file.
package attestlayout

// StopReasons are the stop reasons this reader knows. Any other value is
// "not verified" (point 6), so a value can be added later without a new layout.
var StopReasons = map[string]bool{
	"TENANT_REQUESTED":        true,
	"CONTROL_PLANE_REQUESTED": true,
	"LEASE_ENDED":             true,
	"LEASE_COMPLETED":         true,
	"GOVERNANCE":              true,
	"PROVIDER_STATEMENT":      true,
	"PROVIDER_FAULT":          true,
	"ABANDONED":               true,
}

// KnownStopReason reports whether reason is one of StopReasons.
func KnownStopReason(reason string) bool {
	return StopReasons[reason]
}
