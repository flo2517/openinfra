// Package tenantobjects is the tenant's side of ADR-068: it encrypts objects,
// keeps their keys in a local index, and stores the ciphertext on storage
// nodes run by providers. No Control Plane takes part.
//
// A node sees ciphertext, its padded size and the tenant's storage key. Names,
// true sizes and data keys stay on the tenant's machine. Losing the index loses
// the objects, even with the root seed: it holds the only copy of each wrapped
// key (ADR-068 §4 and §5).
//
// The nodes promise no retention. Audit and Repair are the tenant's only means
// to notice and undo a loss.
package tenantobjects
