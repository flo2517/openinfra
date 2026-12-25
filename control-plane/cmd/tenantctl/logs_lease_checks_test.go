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
		if !strings.Contains(line, "signed head") || !strings.Contains(line, "checked") {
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

// sleepReader takes d to answer each call, and stops when its context does.
type sleepReader struct {
	d     time.Duration
	calls map[string]int
}

func (r *sleepReader) ReadNamedBlob(ctx context.Context, address tenantobjects.NodeAddress, _ []byte, _, _ uint64, sink io.Writer) error {
	r.calls[address.HostPort]++
	if address.HostPort != "a:1" {
		_, err := sink.Write([]byte("x"))
		return err
	}
	select {
	case <-time.After(r.d):
		_, err := sink.Write([]byte("x"))
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestANodeCannotUseMoreThanItsTimeBudget(t *testing.T) {
	oldCall, oldBudget := nodeCallTimeout, nodeBudget
	nodeCallTimeout, nodeBudget = time.Second, 30*time.Millisecond
	defer func() { nodeCallTimeout, nodeBudget = oldCall, oldBudget }()
	reader := &sleepReader{d: 20 * time.Millisecond, calls: map[string]int{}}
	var copies []leaseCopy
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("observation/7/stdout/aa/%020d.sealed", i)
		copies = append(copies, leaseCopy{Node: "a:1", Address: addr("a:1"), Name: name, Size: 1})
		copies = append(copies, leaseCopy{Node: "b:1", Address: addr("b:1"), Name: name, Size: 1})
	}
	ctx := withNodeClock(context.Background())
	got, err := fetchCheckedContents(ctx, reader, copies, nil)
	if err != nil {
		t.Fatal(err)
	}
	if reader.calls["a:1"] > 2 {
		t.Fatalf("a node that uses up its budget is not asked again: %d calls", reader.calls["a:1"])
	}
	for _, named := range got.Names {
		if len(named.Versions) != 1 || !containsNode(named.Versions[0].Nodes, "b:1") {
			t.Fatalf("the other node still gives %s: %+v", named.Name, named.Versions)
		}
	}
}

func containsNode(nodes []string, want string) bool {
	for _, n := range nodes {
		if n == want {
			return true
		}
	}
	return false
}

// A Rust-built signed batch with one envelope byte changed, under its own digest and header, is refused
// by the copy check before any signature is looked at (SG91).
func TestAChangedEnvelopeIsRefusedOnArrival(t *testing.T) {
	raw, err := os.ReadFile("../../internal/observationbatch/testdata/sealed_rust_v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := observationbatch.UnmarshalSealed(raw)
	if err != nil {
		t.Fatal(err)
	}
	sealed.Envelope = append([]byte(nil), sealed.Envelope...)
	sealed.Envelope[len(sealed.Envelope)-1] ^= 0x01
	name := nameFor(sealed.Header.LeaseID, "stdout", sealed.Header.Segment.ID, sealed.Header.FirstSequence)
	blob, err := observationbatch.MarshalSealed(sealed)
	if err != nil {
		t.Fatal(err)
	}
	sig := leaseSignatures{leaseID: sealed.Header.LeaseID}
	err = sig.accept(leaseCopy{Name: name}, blob)
	if !errors.Is(err, observationbatch.ErrDigestMismatch) {
		t.Fatalf("a changed envelope is refused as a digest mismatch: %v", err)
	}
}

// The newest head of a stream is read from a Rust-built head (SG96).
func TestTheNewestHeadIsReadFromTheStream(t *testing.T) {
	raw, err := os.ReadFile("../../internal/observationbatch/testdata/head_rust_v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	h, err := observationbatch.DecodeHead(raw)
	if err != nil {
		t.Fatal(err)
	}
	contents := leaseContents{Names: []namedContents{{Name: "observation/x/head.head", Versions: []version{{Data: raw}}}}}
	cover, height, found := newestHead(contents, h.Stream)
	if !found || height != h.Height {
		t.Fatalf("the head's height is read: found=%v height=%d want %d", found, height, h.Height)
	}
	if h.Covered != nil && cover != h.Covered.LastSequence {
		t.Fatalf("the head's cover is read: %d", cover)
	}
	if _, _, found := newestHead(contents, h.Stream+1); found {
		t.Fatal("a head of another stream is not the stream's newest")
	}
}
