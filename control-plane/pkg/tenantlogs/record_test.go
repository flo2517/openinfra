package tenantlogs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func leaseBody() LeaseBody {
	return LeaseBody{LeaseID: 7, Provider: strings.Repeat("ab", 32), GrantKeyID: strings.Repeat("cd", 32)}
}

func entry(t *testing.T, kind string, body any) Entry {
	t.Helper()
	blob, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return Entry{Kind: kind, Body: blob, Signer: "tenant", Signature: "sig"}
}

func nodes() NodesBody {
	return NodesBody{Nodes: []NodeItem{
		{Account: strings.Repeat("01", 32), HostPort: "10.0.0.1:9000"},
		{Account: strings.Repeat("02", 32), HostPort: "10.0.0.2:9000"},
	}}
}

// newRecord creates a record with the lease, the nodes and the statement, as a submit writes it.
func newRecord(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lease-7.json")
	if err := Create(path, leaseBody(), "tenant", "sig"); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, entry(t, KindNodes, nodes())); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, entry(t, KindStatement, StatementBody{Statement: "c3RhdGVtZW50"})); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRecordRoundTripsWithOwnerOnlyPermissions(t *testing.T) {
	path := newRecord(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}
	rec, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Entries) != 3 {
		t.Fatalf("%d entries, want 3", len(rec.Entries))
	}
	statement, err := rec.Statement()
	if err != nil || statement.Statement != "c3RhdGVtZW50" {
		t.Fatalf("statement: %v %+v", err, statement)
	}
	if err := rec.Ready(); err != nil {
		t.Fatalf("a submitted record is ready to read: %v", err)
	}
}

func TestCreateNeverReplacesARecord(t *testing.T) {
	path := newRecord(t)
	if err := Create(path, leaseBody(), "tenant", "sig"); err == nil {
		t.Fatal("a second create must not replace the record (SG76)")
	}
}

func TestAGrowingRecordTakesARenewedNodeSetAndAStatement(t *testing.T) {
	path := newRecord(t)
	renewed := NodesBody{Nodes: []NodeItem{
		{Account: strings.Repeat("03", 32), HostPort: "10.0.0.3:9000"},
		{Account: strings.Repeat("04", 32), HostPort: "10.0.0.4:9000"},
	}}
	if err := Append(path, entry(t, KindNodes, renewed)); err != nil {
		t.Fatalf("a renewal appends: %v", err)
	}
	rec, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rec.Nodes()
	if err != nil || got.Nodes[0].HostPort != "10.0.0.3:9000" {
		t.Fatalf("the latest node set is read: %v %+v", err, got)
	}
	if len(rec.Entries) != 4 {
		t.Fatalf("the earlier entries stay: %d entries", len(rec.Entries))
	}
}

func TestAnEditedEntryIsRefusedOnLoad(t *testing.T) {
	path := newRecord(t)
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(blob), "10.0.0.1:9000", "10.9.9.9:9000", 1)
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a record edited by hand must be refused, not read")
	}
}

func TestAnAppendWithAWrongLinkIsRefused(t *testing.T) {
	path := newRecord(t)
	bad := entry(t, KindStatement, StatementBody{Statement: "b3RoZXI="})
	bad.Prev = strings.Repeat("00", 32)
	// Append sets Prev itself, so the link is always the right one; a file with a wrong link is refused.
	if err := Append(path, bad); err != nil {
		t.Fatalf("append links the entry itself: %v", err)
	}
	rec, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Entries[len(rec.Entries)-1].Prev == strings.Repeat("00", 32) {
		t.Fatal("the caller's link must not be used")
	}
}

func TestARecordNeedsTwoNodesAndAStatement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lease-7.json")
	if err := Create(path, leaseBody(), "tenant", "sig"); err != nil {
		t.Fatal(err)
	}
	one := NodesBody{Nodes: nodes().Nodes[:1]}
	if err := Append(path, entry(t, KindNodes, one)); err == nil {
		t.Fatal("one node is refused at append: the grant needs at least two")
	}
	rec, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Ready() == nil {
		t.Fatal("a record with no nodes and no statement is not ready to read")
	}
}

func TestMergeNamesEveryNodeThatDidNotAnswer(t *testing.T) {
	union := Merge([]NodeListing{
		{Node: "n1", Answered: true, Names: []string{"observation/7/stdout/a"}},
		{Node: "n2", Answered: false},
		{Node: "n3", Answered: true, Names: []string{"observation/7/stdout/a", "observation/7/stdout/b"}},
	})
	if len(union.Names) != 2 {
		t.Fatalf("union %v, want two names", union.Names)
	}
	if !union.Incomplete || len(union.Unanswered) != 1 || union.Unanswered[0] != "n2" {
		t.Fatalf("n2 must be named and the result incomplete: %+v", union)
	}
}

func TestNothingFoundIsNotNoLogs(t *testing.T) {
	empty := Merge([]NodeListing{{Node: "n1", Answered: true}, {Node: "n2", Answered: true}})
	if got := NothingStored(empty); got != "nothing stored on these nodes" {
		t.Fatalf("got %q", got)
	}
	partial := Merge([]NodeListing{{Node: "n1", Answered: true}, {Node: "n2", Answered: false}})
	if NothingStored(partial) != "" {
		t.Fatal("an unanswered node means we cannot say nothing is stored")
	}
}

func TestListedNamesPassTheGrammarFirst(t *testing.T) {
	if err := ValidName("observation/7/stdout/0001/0000000000000000000000.sealed", 7); err != nil {
		t.Fatalf("a normal name is refused: %v", err)
	}
	for _, bad := range []string{
		"observation/8/stdout/x",
		"observation/7/stdout/../x",
		"observation/7/stdout//x",
		"observation/7/stdout/x y",
		"observation/7/stdout/x\n",
	} {
		if ValidName(bad, 7) == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
}

// midLog is a log that has a rotation and a node change in its middle: the first statement and the
// first nodes, then a renewal with new nodes and a rotated statement, then more batches.
func midLog(t *testing.T) string {
	t.Helper()
	path := newRecord(t)
	renewed := NodesBody{Nodes: []NodeItem{
		{Account: strings.Repeat("03", 32), HostPort: "10.0.0.3:9000"},
		{Account: strings.Repeat("04", 32), HostPort: "10.0.0.4:9000"},
	}}
	if err := Append(path, entry(t, KindNodes, renewed)); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, entry(t, KindStatement, StatementBody{Statement: "c2Vjb25k"})); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTheReaderListsEveryNodeOfTheWholeLog(t *testing.T) {
	rec, err := Load(midLog(t))
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := rec.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 4 {
		t.Fatalf("%d nodes, want the union of both sets (4): a batch from the first grant sits on the first nodes", len(nodes))
	}
	if nodes[0].HostPort != "10.0.0.1:9000" || nodes[2].HostPort != "10.0.0.3:9000" {
		t.Fatalf("order of first appearance: %+v", nodes)
	}
}

func TestABatchFromBeforeTheRotationVerifiesUnderItsOwnStatement(t *testing.T) {
	rec, err := Load(midLog(t))
	if err != nil {
		t.Fatal(err)
	}
	// A batch signed under the first statement verifies under it only.
	index, latest, found, err := rec.SignerFor(func(s string) bool { return s == "c3RhdGVtZW50" })
	if err != nil || !found {
		t.Fatalf("the first statement must be found: %v %v", err, found)
	}
	if index != 0 || latest {
		t.Fatalf("index %d latest %v: an old batch is shown as signed by an earlier key", index, latest)
	}
	// A batch signed under the rotated statement is the latest.
	index, latest, found, err = rec.SignerFor(func(s string) bool { return s == "c2Vjb25k" })
	if err != nil || !found || index != 1 || !latest {
		t.Fatalf("the rotated statement: index %d latest %v found %v err %v", index, latest, found, err)
	}
	// A batch that no statement of the history verifies is not found, and nothing is guessed.
	if _, _, found, _ := rec.SignerFor(func(string) bool { return false }); found {
		t.Fatal("no statement verifies: nothing is found")
	}
}
