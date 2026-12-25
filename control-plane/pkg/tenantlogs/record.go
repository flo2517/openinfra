// Package tenantlogs holds what the tenant's log commands keep beside a lease, and the rules their
// output follows (ADR-053 OW1b, ADR-068 Amendment 2 §6). It reads no chain and no node: the commands
// pass it what they have read.
//
// The lease record is a list of entries, each linked to the digest of the one before it. The file
// only ever grows by an append whose link matches its last entry, so an entry cannot be edited or
// removed without the link failing on load. An edit to an entry is detected that way; removing the last entry is not,
// and the file does not protect itself from its own author. Entries are written by the tenant's own commands: a
// renewed grant names other nodes, a rotated provider key adds a statement. No entry is signed:
// each fact is checked at its source when it is read (the chain's lease, the provider's key in force).
package tenantlogs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Format is the record's version. A reader refuses any other.
const Format = 1

// Entry kinds.
const (
	KindLease     = "lease"     // who the lease is, and the grant's key id
	KindNodes     = "nodes"     // the storage nodes the grant names (at least two)
	KindStatement = "statement" // the provider's key statement, in force from its height
)

// Entry is one written fact. Body depends on the kind; the package reads it through the accessors.
type Entry struct {
	Seq  uint64          `json:"seq"`
	Kind string          `json:"kind"`
	Prev string          `json:"prev"`
	Body json.RawMessage `json:"body"`
}

// Record is the whole file.
type Record struct {
	Format  int     `json:"format"`
	LeaseID uint64  `json:"lease_id"`
	Entries []Entry `json:"entries"`
}

// LeaseBody is the body of a KindLease entry.
type LeaseBody struct {
	LeaseID    uint64 `json:"lease_id"`
	Provider   string `json:"provider"`
	GrantKeyID string `json:"grant_key_id"`
	// Consumer is the tenant's account the lease binds, hex; Genesis is the chain's genesis hash the lease
	// was read under, hex.
	Consumer string `json:"consumer"`
	Genesis  string `json:"genesis"`
}

// NodeItem is one storage node the grant names.
type NodeItem struct {
	Account  string `json:"account"`
	HostPort string `json:"host_port"`
}

// NodesBody is the body of a KindNodes entry.
type NodesBody struct {
	Nodes []NodeItem `json:"nodes"`
}

// StatementBody is the body of a KindStatement entry: the statement's counter and composite public key as the
// check verified them, and the statement's bytes, base64, exactly as they were read.
type StatementBody struct {
	Counter   uint64 `json:"counter"`
	Key       string `json:"key"`
	Statement string `json:"statement"`
}

// digest is the link a following entry carries: SHA-256 of the entry's JSON.
func digest(e Entry) (string, error) {
	blob, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:]), nil
}

// Validate checks the record's structure: the format, the links, and the lease entry. A record that
// is still being written (the lease, not yet the nodes) is valid; Ready says whether it can be read.
func (r Record) Validate() error {
	if r.Format != Format {
		return fmt.Errorf("lease record: format %d, this reader reads %d", r.Format, Format)
	}
	if r.LeaseID == 0 {
		return errors.New("lease record: no lease id")
	}
	if len(r.Entries) == 0 {
		return errors.New("lease record: no entries")
	}
	prev := ""
	for i, e := range r.Entries {
		if e.Seq != uint64(i) {
			return fmt.Errorf("lease record: entry %d has seq %d", i, e.Seq)
		}
		if e.Prev != prev {
			return fmt.Errorf("lease record: entry %d does not link to the entry before it", i)
		}
		if i == 0 && e.Kind != KindLease {
			return errors.New("lease record: the first entry is not the lease")
		}
		next, err := digest(e)
		if err != nil {
			return err
		}
		prev = next
	}
	if _, err := r.Lease(); err != nil {
		return err
	}
	return nil
}

// Ready says whether a reader can use the record: a statement and at least two storage nodes.
func (r Record) Ready() error {
	if err := r.Validate(); err != nil {
		return err
	}
	if _, err := r.Nodes(); err != nil {
		return err
	}
	if _, err := r.Statement(); err != nil {
		return err
	}
	return nil
}

// checkEntry refuses an entry that could never be read: nodes with fewer than two, an empty statement.
func checkEntry(e Entry) error {
	switch e.Kind {
	case KindNodes:
		var body NodesBody
		if err := json.Unmarshal(e.Body, &body); err != nil {
			return fmt.Errorf("nodes body: %w", err)
		}
		if len(body.Nodes) < 2 {
			return fmt.Errorf("%d storage nodes, at least two are needed", len(body.Nodes))
		}
	case KindStatement:
		var body StatementBody
		if err := json.Unmarshal(e.Body, &body); err != nil {
			return fmt.Errorf("statement body: %w", err)
		}
		if body.Statement == "" {
			return errors.New("empty provider key statement")
		}
	case KindLease:
	default:
		return fmt.Errorf("unknown entry kind %q", e.Kind)
	}
	return nil
}

// Lease returns the record's lease entry and checks it names this lease.
func (r Record) Lease() (LeaseBody, error) {
	var body LeaseBody
	if err := json.Unmarshal(r.Entries[0].Body, &body); err != nil {
		return body, fmt.Errorf("lease record: lease body: %w", err)
	}
	if body.LeaseID != r.LeaseID {
		return body, fmt.Errorf("lease record: lease id %d in the body, %d in the record", body.LeaseID, r.LeaseID)
	}
	return body, nil
}

// Nodes returns the latest nodes entry, which is the set a reader lists. It needs at least two.
func (r Record) Nodes() (NodesBody, error) {
	var found *Entry
	for i := range r.Entries {
		if r.Entries[i].Kind == KindNodes {
			found = &r.Entries[i]
		}
	}
	var body NodesBody
	if found == nil {
		return body, errors.New("lease record: no storage nodes")
	}
	if err := json.Unmarshal(found.Body, &body); err != nil {
		return body, fmt.Errorf("lease record: nodes body: %w", err)
	}
	if len(body.Nodes) < 2 {
		return body, fmt.Errorf("lease record: %d storage nodes, at least two are needed", len(body.Nodes))
	}
	return body, nil
}

// Statement returns the latest provider key statement. A provider that is gone is read with it.
func (r Record) Statement() (StatementBody, error) {
	var found *Entry
	for i := range r.Entries {
		if r.Entries[i].Kind == KindStatement {
			found = &r.Entries[i]
		}
	}
	var body StatementBody
	if found == nil {
		return body, errors.New("lease record: no provider key statement")
	}
	if err := json.Unmarshal(found.Body, &body); err != nil {
		return body, fmt.Errorf("lease record: statement body: %w", err)
	}
	if body.Statement == "" {
		return body, errors.New("lease record: empty provider key statement")
	}
	return body, nil
}

// Create starts a record with its first entry: the lease. It is refused when the file exists, so a
// second submit cannot replace what a reader trusts.
func Create(path string, lease LeaseBody) error {
	if len(lease.Genesis) != 64 {
		return errors.New("lease record: the genesis hash is not 32 bytes of hex")
	}
	body, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	rec := Record{Format: Format, LeaseID: lease.LeaseID, Entries: []Entry{{
		Seq: 0, Kind: KindLease, Body: body,
	}}}
	if err := rec.Validate(); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("lease record %s exists: append to it, do not create it again", path)
	}
	return write(path, rec)
}

// Append adds one entry to the end of the record. The entry's Seq and Prev are set here, so a caller
// cannot write a link that does not match. Nothing else changes the file.
func Append(path string, e Entry) error {
	rec, err := Load(path)
	if err != nil {
		return err
	}
	last, err := digest(rec.Entries[len(rec.Entries)-1])
	if err != nil {
		return err
	}
	if err := checkEntry(e); err != nil {
		return err
	}
	e.Seq = uint64(len(rec.Entries))
	e.Prev = last
	rec.Entries = append(rec.Entries, e)
	if err := rec.Validate(); err != nil {
		return err
	}
	return write(path, rec)
}

// Load reads a record and validates it, so a file edited by hand is refused.
func Load(path string) (Record, error) {
	var rec Record
	blob, err := os.ReadFile(path)
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(blob, &rec); err != nil {
		return rec, fmt.Errorf("lease record %s: %w", path, err)
	}
	return rec, rec.Validate()
}

// write replaces the file atomically with owner-only permissions.
func write(path string, rec Record) error {
	blob, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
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
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	folder, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer folder.Close()
	return folder.Sync()
}

// NodeListing is one node's answer to the listing of a lease's objects.
type NodeListing struct {
	Node     string
	Answered bool
	Names    []string
}

// Union is the listing across the grant's nodes, as the reader prints it.
type Union struct {
	Names      []string
	Unanswered []string
	Incomplete bool
}

// Merge takes the union of the names the nodes listed. A node that did not answer makes the result
// incomplete and is named: a name it may hold is then not in the union.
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
// logs": that would read an absence on these nodes as an absence of output.
func NothingStored(union Union) string {
	if len(union.Names) == 0 && !union.Incomplete {
		return "nothing stored on these nodes"
	}
	return ""
}

// ValidName reports whether a listed name is one the reader may fetch: it starts with the lease's
// prefix, and it has only letters, digits, dot, dash, underscore and slash, with no empty segment and
// no dot segment. The grammar is checked before any local file is made.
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

// AllNodes is the union of every nodes entry: a batch written under an earlier grant may sit on an
// earlier node set, so the reader lists all of them (the correction to the latest-only rule). The
// order is the order of first appearance, and a node is named once.
func (r Record) AllNodes() ([]NodeItem, error) {
	seen := map[NodeItem]bool{}
	var out []NodeItem
	for _, e := range r.Entries {
		if e.Kind != KindNodes {
			continue
		}
		var body NodesBody
		if err := json.Unmarshal(e.Body, &body); err != nil {
			return nil, fmt.Errorf("lease record: nodes body: %w", err)
		}
		for _, node := range body.Nodes {
			if !seen[node] {
				seen[node] = true
				out = append(out, node)
			}
		}
	}
	return out, nil
}

// StatementBodies is every provider key statement entry in the record, oldest first.
func (r Record) StatementBodies() ([]StatementBody, error) {
	var out []StatementBody
	for _, e := range r.Entries {
		if e.Kind != KindStatement {
			continue
		}
		var body StatementBody
		if err := json.Unmarshal(e.Body, &body); err != nil {
			return nil, fmt.Errorf("lease record: statement body: %w", err)
		}
		out = append(out, body)
	}
	return out, nil
}

// Statements is every provider key statement in the record, oldest first.
func (r Record) Statements() ([]string, error) {
	var out []string
	for _, e := range r.Entries {
		if e.Kind != KindStatement {
			continue
		}
		var body StatementBody
		if err := json.Unmarshal(e.Body, &body); err != nil {
			return nil, fmt.Errorf("lease record: statement body: %w", err)
		}
		out = append(out, body.Statement)
	}
	return out, nil
}

// SignerFor tries the record's statements newest first, and returns the index (oldest first) of the
// first one that verifies a batch, with whether it is the newest. A batch signed before a rotation
// verifies only under an older statement, and the reader shows that it is not the latest key.
func (r Record) SignerFor(verifies func(statement string) bool) (index int, latest bool, found bool, err error) {
	statements, err := r.Statements()
	if err != nil {
		return 0, false, false, err
	}
	for i := len(statements) - 1; i >= 0; i-- {
		if verifies(statements[i]) {
			return i, i == len(statements)-1, true, nil
		}
	}
	return 0, false, false, nil
}

// NewEntry makes an entry of the given kind from its body. Seq and Prev are set by Append.
func NewEntry(kind string, body any) (Entry, error) {
	blob, err := json.Marshal(body)
	if err != nil {
		return Entry{}, fmt.Errorf("encode the %s entry: %w", kind, err)
	}
	return Entry{Kind: kind, Body: blob}, nil
}
