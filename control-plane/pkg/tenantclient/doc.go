// Package tenantclient is the Go tenant SDK (ADR-062 Stage D): the tenant's
// own signing, submission and stop path. It signs with the tenant's Ed25519
// key and talks only to the chain endpoint and the mailboxes the tenant
// names, never to a Control Plane (ADR-043 §2, ADR-045 §1).
//
// The package moved from internal/tenantclient to pkg/tenantclient so other
// modules can import it. Its surface is not yet frozen; the spec encoding is
// pinned by the golden and drift tests in this directory.
package tenantclient
