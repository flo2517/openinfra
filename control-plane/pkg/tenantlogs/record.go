// Package tenantlogs holds what the tenant's log commands keep beside a lease, and the rules their
// output follows (ADR-053 OW1b, ADR-068 Amendment 2 §6). It reads no chain and no node: the commands
// pass it what they have read.
package tenantlogs

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LeaseRecord is the tenant's own copy, written when the lease is submitted while the provider is
// there. It is what a reader needs when the provider is gone: the provider's key statement (the chain
// holds only the Ed25519 half), the pin, and the storage nodes the grant names (SG75, SG76).
type LeaseRecord struct {
	LeaseID    uint64     `json:"lease_id"`
	Provider   string     `json:"provider"`
	Statement  string     `json:"statement"`
	GrantKeyID string     `json:"grant_key_id"`
	Nodes      []NodeItem `json:"nodes"`
}

// NodeItem is one storage node the grant names: its account and its host and port.
type NodeItem struct {
	Account  string `json:"account"`
	HostPort string `json:"host_port"`
}

// Validate refuses a record a reader cannot use: a missing statement, no nodes, or fewer than two
// of them (ADR-068 A2 point 1: at least two, run by different people).
func (r LeaseRecord) Validate() error {
	if r.LeaseID == 0 {
		return errors.New("lease record: no lease id")
	}
	if r.Statement == "" {
		return errors.New("lease record: no provider key statement")
	}
	if len(r.Nodes) < 2 {
		return fmt.Errorf("lease record: %d storage nodes, at least two are needed", len(r.Nodes))
	}
	return nil
}

// Save writes the record atomically with owner-only permissions. A record that exists is replaced
// only by an identical write, so a second submit cannot change the nodes a reader trusts (SG76).
func Save(path string, record LeaseRecord) error {
	if err := record.Validate(); err != nil {
		return err
	}
	blob, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	if existing, err := os.ReadFile(path); err == nil {
		if string(existing) == string(blob) {
			return nil
		}
		return fmt.Errorf("lease record %s exists with different contents: not replaced", path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".lease-record-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load reads a record and validates it.
func Load(path string) (LeaseRecord, error) {
	var record LeaseRecord
	blob, err := os.ReadFile(path)
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(blob, &record); err != nil {
		return record, fmt.Errorf("lease record %s: %w", path, err)
	}
	return record, record.Validate()
}

// NodeListing is one node's answer to the listing of a lease's objects: the names it holds, and
// whether it answered at all.
type NodeListing struct {
	Node     string
	Answered bool
	Names    []string
}

// Union is the listing across the grant's nodes, as the reader prints it (SG77).
type Union struct {
	Names      []string
	Unanswered []string
	Incomplete bool
}

// Merge takes the union of the names the nodes listed. A node that did not answer makes the result
// incomplete and is named: a name it may hold is then not in the union, and the reader must say so.
func Merge(listings []NodeListing) Union {
	seen := map[string]bool{}
	var union Union
	for _, listing := range listings {
		if !listing.Answered {
			union.Unanswered = append(union.Unanswered, listing.Node)
			union.Incomplete = true
			continue
		}
		for _, name := range listing.Names {
			if !seen[name] {
				seen[name] = true
				union.Names = append(union.Names, name)
			}
		}
	}
	return union
}

// NothingStored is what the reader says when no node holds a name for the lease. It never says "no
// logs": a node that holds nothing shows nothing stored there, not that the lease had no output.
func NothingStored(union Union) string {
	if len(union.Names) == 0 && !union.Incomplete {
		return "nothing stored on these nodes"
	}
	return ""
}

// ValidName reports whether a listed name is one the reader may fetch: it starts with the lease's
// prefix, and it has only letters, digits, dot, dash, underscore and slash, with no empty segment and
// no dot segment. The grammar is checked before any local file is made (SG77).
func ValidName(name string, leaseID uint64) error {
	prefix := fmt.Sprintf("observation/%d/", leaseID)
	if !strings.HasPrefix(name, prefix) {
		return fmt.Errorf("listed name %q is not under %s", name, prefix)
	}
	for _, r := range name {
		ok := r == '/' || r == '.' || r == '-' || r == '_' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return fmt.Errorf("listed name %q has a character outside the grammar", name)
		}
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("listed name %q has an empty or dot segment", name)
		}
	}
	return nil
}
