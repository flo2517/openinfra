package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// nameFor is the name the Agent gives a batch with this header.
func nameFor(lease uint64, stream string, id [16]byte, first uint64) string {
	return fmt.Sprintf("observation/%d/%s/%s/%020d.sealed", lease, stream, hex.EncodeToString(id[:]), first)
}

func TestTheNameMustBeTheNameOfItsHeader(t *testing.T) {
	id := [16]byte{1, 2, 3}
	h := observationbatch.Header{LeaseID: 7, Stream: observationbatch.StreamStdout, FirstSequence: 5}
	h.Segment.ID = id
	if err := batchNameMatches(nameFor(7, "stdout", id, 5), 7, h); err != nil {
		t.Fatalf("the Agent's own name passes: %v", err)
	}
	if err := batchNameMatches(nameFor(7, "stdout", id, 6), 7, h); err == nil {
		t.Fatal("a name with another first sequence is refused")
	}
	if err := batchNameMatches(nameFor(7, "stderr", id, 5), 7, h); err == nil {
		t.Fatal("a name in the other stream is refused")
	}
	other := [16]byte{9}
	if err := batchNameMatches(nameFor(7, "stdout", other, 5), 7, h); err == nil {
		t.Fatal("a name in another segment is refused")
	}
	if err := batchNameMatches(nameFor(8, "stdout", id, 5), 7, h); err == nil {
		t.Fatal("a name of another lease is refused")
	}
	underscored := "observation/7/stdout/" + hex.EncodeToString(id[:]) + "_x/00000000000000000005.sealed"
	if err := batchNameMatches(underscored, 7, h); err == nil {
		t.Fatal("an underscore in a name is refused: the Agent never writes one (SG92)")
	}
}

func TestAJunkCopyIsRejectedAndAnHonestNodeIsStillRead(t *testing.T) {
	name := "observation/7/stdout/aa/00000000000000000000.sealed"
	copies := []leaseCopy{
		{Node: "a:1", Address: addr("a:1"), Name: name, Size: 4},
		{Node: "b:1", Address: addr("b:1"), Name: name, Size: 4},
	}
	reader := copyReader{held: map[string][]byte{"a:1": []byte("junk"), "b:1": []byte("good")}}
	accept := func(c leaseCopy, data []byte) error {
		if string(data) == "junk" {
			return errors.New("not a batch")
		}
		return nil
	}
	got, err := fetchCheckedContents(context.Background(), reader, copies, accept)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Names) != 1 || len(got.Names[0].Versions) != 1 || got.Names[0].Versions[0].Nodes[0] != "b:1" {
		t.Fatalf("the honest copy is the one content: %+v", got.Names)
	}
	if len(got.Names[0].Rejected) != 1 || got.Names[0].Rejected[0] != "a:1" {
		t.Fatalf("the node that gave the junk is named as rejected: %v", got.Names[0].Rejected)
	}
	if len(got.incompleteReasons()) == 0 {
		t.Fatal("a rejected copy keeps the read from being complete")
	}
}

func TestANodeThatRunsOutOfTimeIsNotAskedAgain(t *testing.T) {
	old := nodeCallTimeout
	nodeCallTimeout = 20 * time.Millisecond
	defer func() { nodeCallTimeout = old }()
	hang := &hangingReader{hangs: "a:1"}
	copies := []leaseCopy{
		{Node: "a:1", Address: addr("a:1"), Name: "observation/7/stdout/aa/00000000000000000000.sealed", Size: 1},
		{Node: "b:1", Address: addr("b:1"), Name: "observation/7/stdout/aa/00000000000000000000.sealed", Size: 1},
		{Node: "a:1", Address: addr("a:1"), Name: "observation/7/stdout/aa/00000000000000000001.sealed", Size: 1},
		{Node: "b:1", Address: addr("b:1"), Name: "observation/7/stdout/aa/00000000000000000001.sealed", Size: 1},
	}
	got, err := fetchCheckedContents(context.Background(), hang, copies, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hang.calls != 1 {
		t.Fatalf("the node that ran out of time is asked once, got %d calls", hang.calls)
	}
	for _, named := range got.Names {
		if len(named.Versions) != 1 || named.Versions[0].Nodes[0] != "b:1" {
			t.Fatalf("the other node still gives the content of %s: %+v", named.Name, named.Versions)
		}
		if len(named.Unserved) != 1 || named.Unserved[0] != "a:1" {
			t.Fatalf("the timed-out node is named as unserved: %v", named.Unserved)
		}
	}
}

// hangingReader blocks on one node until its call times out, and answers the others.
type hangingReader struct {
	hangs string
	calls int
}

func (h *hangingReader) ReadNamedBlob(ctx context.Context, address tenantobjects.NodeAddress, _ []byte, _, _ uint64, sink io.Writer) error {
	if address.HostPort == h.hangs {
		h.calls++
		<-ctx.Done()
		return ctx.Err()
	}
	_, err := sink.Write([]byte("x"))
	return err
}

// endlessLister answers every page with another name and says more follow.
type endlessLister struct{ n int }

func (e *endlessLister) ListNamed(_ context.Context, _ tenantobjects.NodeAddress, _, _ string) (tenantobjects.NamedPage, error) {
	e.n++
	return tenantobjects.NamedPage{Objects: []tenantobjects.NamedObject{{Name: fmt.Sprintf("observation/7/n%d", e.n), Held: true}}, More: true}, nil
}

func TestAListingThatHitsThePageBoundIsNotAnAnswer(t *testing.T) {
	lister := &endlessLister{}
	_, unanswered, err := listLeaseCopies(context.Background(), lister, []tenantobjects.NodeAddress{node("a:1")}, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(unanswered) != 1 || unanswered[0] != "a:1" {
		t.Fatalf("a listing past the page bound is not answered: %v", unanswered)
	}
}

func TestAMalformedNameOnlyCostsItsNode(t *testing.T) {
	lister := fakeLister{names: map[string][]string{
		"a:1": {"observation/7/bad name.sealed"},
		"b:1": {"observation/7/stdout/aa/00000000000000000000.sealed"},
	}}
	copies, unanswered, err := listLeaseCopies(context.Background(), lister, []tenantobjects.NodeAddress{node("a:1"), node("b:1")}, 7)
	if err != nil {
		t.Fatalf("a bad name is no longer an error for the listing: %v", err)
	}
	if len(unanswered) != 1 || unanswered[0] != "a:1" {
		t.Fatalf("the node with the bad name is not answered: %v", unanswered)
	}
	if len(copies) != 1 || copies[0].Node != "b:1" {
		t.Fatalf("the other node is still listed: %+v", copies)
	}
}

func TestIncompleteReadsAreExitSixOnlyUnderStrict(t *testing.T) {
	var out nopWriter
	incomplete := leaseContents{Unread: []string{"observation/7/stdout/aa/00000000000000000000.sealed (from a:1)"}}
	reasons := incomplete.incompleteReasons()
	if len(reasons) == 0 {
		t.Fatal("an unread name is a reason")
	}
	err := leaseExit(&out, true, reasons)
	var coded exitCodeError
	if !errors.As(err, &coded) || coded.code != exitIncomplete {
		t.Fatalf("under --strict an incomplete read is exit 6: %v", err)
	}
	if err := leaseExit(&out, false, reasons); err != nil {
		t.Fatalf("without --strict the reasons are printed, not an error: %v", err)
	}
	if err := leaseExit(&out, true, nil); err != nil {
		t.Fatalf("nothing missing is not an error (and is not a proof): %v", err)
	}
}

func TestAStreamWithoutAClosingRecordIsIncomplete(t *testing.T) {
	if got := streamIncomplete(logReport{ClosingRecord: false}); len(got) == 0 {
		t.Fatal("a stream with no closing record names it")
	}
}

func TestTheReaderSaysItDoesNotCheckTheEndsOfStreams(t *testing.T) {
	for _, stream := range []observationbatch.Stream{observationbatch.StreamStdout, observationbatch.StreamStderr} {
		line := headsLimitation(stream)
		if !strings.Contains(line, "signed heads") || !strings.Contains(line, "cut at its end") {
			t.Fatalf("the limitation is printed for %v: %q", stream, line)
		}
	}
}

func TestTwoNamesNeverShareAFile(t *testing.T) {
	contents := leaseContents{Names: []namedContents{
		{Name: "observation/7/stdout/a_0/00000000000000000000.sealed", Versions: []version{{Data: []byte("first")}}},
		{Name: "observation/7/stdout/a/0/00000000000000000000.sealed", Versions: []version{{Data: []byte("second")}}},
	}}
	dir, err := writeSealedFolder(contents)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	first, _ := os.ReadFile(filepath.Join(dir, "000000.sealed"))
	second, _ := os.ReadFile(filepath.Join(dir, "000001.sealed"))
	if string(first) != "first" || string(second) != "second" {
		t.Fatalf("each name keeps its own file: %q %q", first, second)
	}
}

type nopWriter struct{}

func (nopWriter) Write(p []byte) (int, error) { return len(p), nil }

var _ = time.Second
