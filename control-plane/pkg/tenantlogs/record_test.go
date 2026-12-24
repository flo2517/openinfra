package tenantlogs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func record() LeaseRecord {
	return LeaseRecord{
		LeaseID:    7,
		Provider:   strings.Repeat("ab", 32),
		Statement:  "c3RhdGVtZW50",
		GrantKeyID: strings.Repeat("cd", 32),
		Nodes: []NodeItem{
			{Account: strings.Repeat("01", 32), HostPort: "10.0.0.1:9000"},
			{Account: strings.Repeat("02", 32), HostPort: "10.0.0.2:9000"},
		},
	}
}

func TestRecordRoundTripsWithOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lease-7.json")
	if err := Save(path, record()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Statement != record().Statement || len(got.Nodes) != 2 {
		t.Fatalf("round trip changed the record: %+v", got)
	}
}

func TestRecordReplacesOnlyWithTheSameContents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lease-7.json")
	if err := Save(path, record()); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, record()); err != nil {
		t.Fatalf("the same record again is not an error: %v", err)
	}
	other := record()
	other.Nodes[0].HostPort = "10.9.9.9:9000"
	if err := Save(path, other); err == nil {
		t.Fatal("a different record must not replace the saved one (SG76)")
	}
}

func TestRecordNeedsTwoNodesAndAStatement(t *testing.T) {
	one := record()
	one.Nodes = one.Nodes[:1]
	if err := one.Validate(); err == nil {
		t.Fatal("one node is refused: the grant needs at least two")
	}
	nostatement := record()
	nostatement.Statement = ""
	if err := nostatement.Validate(); err == nil {
		t.Fatal("no statement is refused: the provider may be gone")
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
	good := "observation/7/stdout/0001/0000000000000000000000.sealed"
	if err := ValidName(good, 7); err != nil {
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
