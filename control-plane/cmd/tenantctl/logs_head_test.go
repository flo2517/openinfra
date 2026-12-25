package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/openinfra/network/pkg/tenantobjects"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/observationbatch"
)

func headRustVector(t *testing.T) ([]byte, []byte) {
	t.Helper()
	blob, err := os.ReadFile("../../internal/observationbatch/testdata/head_rust_v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	keyHex, err := os.ReadFile("../../internal/observationbatch/testdata/head_rust_v2.pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(keyHex)))
	if err != nil {
		t.Fatal(err)
	}
	return blob, pub
}

// headFileName is the local name the writer gives a head: its object name with "/" as "_" (SG24).
func headFileName(t *testing.T, blob []byte) string {
	t.Helper()
	h, err := observationbatch.DecodeHead(blob)
	if err != nil {
		t.Fatal(err)
	}
	cover := "none"
	if h.Covered != nil {
		cover = fmt.Sprintf("%020d", h.Covered.LastSequence)
	}
	return fmt.Sprintf("observation_%d_stdout_%x_head-%020d-%s.head", h.LeaseID, h.Segment, h.Height, cover)
}

// A head the Agent wrote is read from the folder, verified, and kept; a bad one is counted.
func TestReadHeadsKeepsVerifiedAndCountsRefused(t *testing.T) {
	blob, pub := headRustVector(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, headFileName(t, blob)), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 1
	if err := os.WriteFile(filepath.Join(dir, "observation_42_stdout_"+strings.Repeat("0", 32)+"_head-"+strings.Repeat("0", 20)+"-none.head"), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	heads, refused, err := readHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa))
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 1 || refused != 1 {
		t.Fatalf("heads %d refused %d", len(heads), refused)
	}
	other, _, err := readHeads(dir, 7, observationbatch.StreamStdout, pub, filled(0xaa))
	if err != nil || len(other) != 0 {
		t.Fatalf("another lease's head was kept: %d, %v", len(other), err)
	}
}

func TestReportHeadsNeverSaysComplete(t *testing.T) {
	head := observationbatch.Head{Height: 1_000, Covered: &observationbatch.HeadCover{LastSequence: 7, Link: [32]byte{9}}}
	span := linkSpan{First: 0, Last: 7, Link: [32]byte{9}}
	cases := []struct {
		name    string
		heads   []observationbatch.Head
		refused int
		found   logReport
		height  uint64
		want    string
	}{
		{"none", nil, 0, logReport{}, 1_000, "no signed head is readable"},
		{"stale", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{span}, Last: 7}, 1_000 + observationbatch.HeadMaxAgeBlocks + 1, "limit 40"},
		{"fresh and matching", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{span}, Last: 7}, 1_005, "covers the newest verified batch"},
		{"tail hidden", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{{Last: 5, Link: [32]byte{1}}}, Last: 5}, 1_005, "the tail is not verified"},
		{"link differs", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{{Last: 7, Link: [32]byte{1}}}, Last: 7}, 1_005, "the batches and the head disagree"},
		{"refused counted", []observationbatch.Head{head}, 2, logReport{Spans: []linkSpan{span}, Last: 7}, 1_005, "2 signed head(s) did not verify"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			reportHeads(&out, c.heads, c.refused, c.found, c.height)
			text := out.String()
			if !strings.Contains(text, c.want) {
				t.Fatalf("want %q in:\n%s", c.want, text)
			}
			if strings.Contains(text, "complete") && !strings.Contains(text, "not") {
				t.Fatalf("the report claims completeness:\n%s", text)
			}
		})
	}
}

// SG15: a head of another chain (another genesis) is refused, even with a valid signature.
func TestReadHeadsRefusesAnotherGenesis(t *testing.T) {
	blob, pub := headRustVector(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "observation_42_stdout_x_head.head"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	heads, refused, err := readHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0x01))
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 0 || refused != 1 {
		t.Fatalf("a head of another chain was kept: %d kept, %d refused", len(heads), refused)
	}
}

func filled(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

// SG18: two verified heads of one segment that disagree at one sequence are reported as proof.
func TestReportHeadsShowsTwoHeadsThatDisagree(t *testing.T) {
	seg := [16]byte{7}
	a := observationbatch.Head{Segment: seg, Height: 100, Covered: &observationbatch.HeadCover{LastSequence: 9, Link: [32]byte{1}}}
	b := observationbatch.Head{Segment: seg, Height: 120, Covered: &observationbatch.HeadCover{LastSequence: 9, Link: [32]byte{2}}}
	var out bytes.Buffer
	reportHeads(&out, []observationbatch.Head{a, b}, 0, logReport{Spans: []linkSpan{{Last: 9, Link: [32]byte{2}}}, Last: 9}, 120)
	if !strings.Contains(out.String(), "disagree at sequence 9") {
		t.Fatalf("two disagreeing heads were not reported:\n%s", out.String())
	}
}

// SG19: junk head names with a huge height must not push out the good heads of the segment.
func TestReadHeadsGoesDownTheNamesPastJunk(t *testing.T) {
	blob, pub := headRustVector(t)
	dir := t.TempDir()
	junk := []byte("not a head")
	for i := 0; i < 5; i++ {
		name := "head-18446744073709551615-" + strings.Repeat("0", 19) + string(rune('0'+i)) + ".head"
		if err := os.WriteFile(filepath.Join(dir, name), junk, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The head under its own name, and two copies under other names: one head, one per height (SG24).
	if err := os.WriteFile(filepath.Join(dir, headFileName(t, blob)), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		copyName := strings.Replace(headFileName(t, blob), "stdout", fmt.Sprintf("stdout%d", i), 1)
		if err := os.WriteFile(filepath.Join(dir, copyName), blob, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	heads, _, err := readHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa))
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 1 {
		t.Fatalf("the good head was pushed out by junk names, or counted twice: %d kept", len(heads))
	}
}

// fakeRPC answers chain_getBlockHash with a fixed hash.
type fakeRPC struct{ hash [32]byte }

func (f fakeRPC) Call(method string, params ...any) (json.RawMessage, error) {
	return json.Marshal("0x" + hex.EncodeToString(f.hash[:]))
}

// SG20: a head far above the finalized height is refused; one within the slack is set aside.
func TestHeadsFarAheadAreRefusedAndNearOnesUnchecked(t *testing.T) {
	far := observationbatch.Head{Height: 1_000 + headAheadSlack + 1}
	near := observationbatch.Head{Height: 1_000 + 1}
	checked, unchecked, refused, err := headsOnChain(fakeRPC{}, []observationbatch.Head{far, near}, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(checked) != 0 || unchecked != 1 || refused != 1 {
		t.Fatalf("checked %d, unchecked %d, refused %d", len(checked), unchecked, refused)
	}
}

// SG18: a read whose newest checked head is lower than one seen before raises an alert.
func TestProgressAlertsWhenAHeadWasWithheld(t *testing.T) {
	span := linkSpan{First: 0, Last: 7, Link: [32]byte{9}}
	prev := &verifiedPoint{LastSequence: 7, LastLinkHex: hex.EncodeToString(span.Link[:]), HeadHeight: 500}
	alerts := progressAlerts(prev, logReport{Started: true, Spans: []linkSpan{span}, Last: 7, HeadHeight: 0}, false)
	if len(alerts) != 1 || !strings.Contains(alerts[0], "a head was withheld") {
		t.Fatalf("a withheld head was not alerted: %v", alerts)
	}
	if alerts := progressAlerts(prev, logReport{Started: true, Spans: []linkSpan{span}, Last: 7, HeadHeight: 500}, false); len(alerts) != 0 {
		t.Fatalf("an unchanged head alerted: %v", alerts)
	}
}

// The old-heads listing (SG23, SG21): a checked head whose name matches can be listed, but never the
// progress head, never a head that is not checked, and never a copy under another name.
func TestOldHeadNamesOnlyListsCheckedHeadsWithMatchingNames(t *testing.T) {
	blob, pub := headRustVector(t)
	rpc := fakeRPC{hash: filled(0xbb)}
	dir := t.TempDir()
	good := headFileName(t, blob)
	if err := os.WriteFile(filepath.Join(dir, good), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	names, err := oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), rpc, 1_300, 0, 0)
	if err != nil || len(names) != 1 || names[0] != good {
		t.Fatalf("a checked head with its own name is listed: %v %v", names, err)
	}
	if names, _ := oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), rpc, 1_300, 1, 0); len(names) != 0 {
		t.Fatalf("the newest checked head is kept: %v", names)
	}
	if names, _ := oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), rpc, 1_300, 0, 1234); len(names) != 0 {
		t.Fatalf("the progress head was listed: %v", names)
	}
	if names, _ := oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), rpc, 1_000, 0, 0); len(names) != 0 {
		t.Fatalf("a head beyond the finalized height plus slack was listed: %v", names)
	}
	if names, _ := oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), fakeRPC{hash: filled(0xcc)}, 1_300, 0, 0); len(names) != 0 {
		t.Fatalf("a head with a hash that is not the finalized block was listed: %v", names)
	}
	copyName := "observation_42_stdout_" + strings.Repeat("0", 32) + "_head-00000000000000009999-00000000000000000007.head"
	if err := os.WriteFile(filepath.Join(dir, copyName), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if names, _ := oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), rpc, 10_000, 0, 0); len(names) != 1 {
		t.Fatalf("a copy under a name that does not match its signed height was listed: %v", names)
	}
}

// SG24: a copy of a head under another segment's prefix is not that head's name, and a second
// head at one height is not a second "newest" head.
func TestHeadNameIsTheWholeNameWithItsSegment(t *testing.T) {
	blob, pub := headRustVector(t)
	h, err := observationbatch.DecodeHead(blob)
	if err != nil {
		t.Fatal(err)
	}
	own := headFileName(t, blob)
	if !headNameMatches(own, h, observationbatch.StreamStdout) {
		t.Fatalf("the head's own name does not match: %s", own)
	}
	other := strings.Replace(own, fmt.Sprintf("%x", h.Segment), strings.Repeat("0", 32), 1)
	if headNameMatches(other, h, observationbatch.StreamStdout) {
		t.Fatalf("a copy under another segment's prefix matched: %s", other)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, other), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	heads, refused, err := readHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa))
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 0 || refused != 1 {
		t.Fatalf("a copy under another segment was read as the head: %d kept, %d refused", len(heads), refused)
	}
}

// SG17: the deletion refuses when a head in the folder cannot be verified, before it asks anything,
// and never deletes the newest verified head of a segment.
func TestDeleteRefusesAnUnverifiedHeadAndTheNewest(t *testing.T) {
	blob, pub := headRustVector(t)
	own := headFileName(t, blob)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, own), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "observation_42_stdout_"+strings.Repeat("1", 32)+"_head-junk.head"), []byte("not a head"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs strings.Builder
	err := deleteListedHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), []string{own}, "k", "n", "c", false, true, &out, &errs)
	if err == nil || !strings.Contains(err.Error(), "cannot be read or verified") {
		t.Fatalf("an unverified head in the folder did not refuse: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "observation_42_stdout_"+strings.Repeat("1", 32)+"_head-junk.head")); err != nil {
		t.Fatal(err)
	}
	err = deleteListedHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), []string{own}, "k", "n", "c", false, true, &out, &errs)
	if err == nil || !strings.Contains(err.Error(), "newest verified head") {
		t.Fatalf("the newest verified head was not refused: %v", err)
	}
}

// SG26: a large folder becomes one call per segment, each with only that segment's names, and
// nothing is dropped or repeated.
func TestGroupBySegmentOnALargeFolder(t *testing.T) {
	var local []string
	for seg := 0; seg < 2; seg++ {
		segHex := strings.Repeat(string(rune('a'+seg)), 32)
		for i := 0; i < 6_000; i++ {
			local = append(local, fmt.Sprintf("observation_42_stdout_%s_head-%020d-none.head", segHex, i))
		}
	}
	objects, segments, bySegment := groupBySegment(local)
	if len(objects) != 12_000 || len(segments) != 2 {
		t.Fatalf("%d objects in %d segments", len(objects), len(segments))
	}
	total := 0
	for _, segment := range segments {
		group := bySegment[segment]
		total += len(group)
		for _, object := range group {
			if !strings.HasPrefix(object, segment+"/head-") {
				t.Fatalf("a name in another segment's call: %s", object)
			}
		}
	}
	if total != 12_000 {
		t.Fatalf("the calls carry %d names, want 12000", total)
	}
	if !strings.HasPrefix(objects[0], "observation/42/stdout/") {
		t.Fatalf("the object name is not the writer's: %s", objects[0])
	}
}

// fakeFolder is a node's names for one segment: it deletes at most page names per run, and then
// stops with a StoppedError after the last name it handled, as storage's DeleteNamed does.
type fakeFolder struct {
	held map[string]bool
	page int
	runs int
}

func (f *fakeFolder) delete(_ context.Context, names []string) ([]string, error) {
	f.runs++
	var deleted []string
	var after string
	for _, name := range names {
		if !f.held[name] {
			after = name
			continue
		}
		if len(deleted) == f.page {
			// Stopped with this name still to do: every name before it is handled.
			return deleted, &tenantobjects.StoppedError{After: after, Err: status.Error(codes.ResourceExhausted, "the node serves ten pages a minute")}
		}
		delete(f.held, name)
		deleted = append(deleted, name)
		after = name
	}
	return deleted, nil
}

// SG26: a large folder is emptied in one run of the command, and running it again only finds what is
// left. The test runs the whole command several times with the same list until the folder is empty.
func TestLargeCleanupEmptiesTheFolderAcrossStops(t *testing.T) {
	var names []string
	held := map[string]bool{}
	for i := 0; i < 12_000; i++ {
		name := fmt.Sprintf("observation/42/stdout/%s/head-%020d-none.head", strings.Repeat("a", 32), i)
		names = append(names, name)
		held[name] = true
	}
	folder := &fakeFolder{held: held, page: 2_500}
	var out, errs strings.Builder
	for run := 0; run < 10 && len(folder.held) > 0; run++ {
		if err := deleteSegmentUntilDone(context.Background(), folder.delete, names, noWait, "node", &out, &errs); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
	}
	if len(folder.held) != 0 {
		t.Fatalf("%d names are still held after the command ran", len(folder.held))
	}
	if got := strings.Count(out.String(), ": deleted "); got != 12_000 {
		t.Fatalf("%d deletions printed, want 12000", got)
	}
}

// A stop that makes no progress ends the segment instead of looping.
func TestNoProgressStopsInsteadOfLooping(t *testing.T) {
	stuck := func(context.Context, []string) ([]string, error) {
		return nil, &tenantobjects.StoppedError{Err: status.Error(codes.ResourceExhausted, "the node is busy")}
	}
	var out, errs strings.Builder
	err := deleteSegmentUntilDone(context.Background(), stuck, []string{"observation/42/stdout/x/head-1.head"}, noWait, "node", &out, &errs)
	if err == nil || !strings.Contains(err.Error(), "no progress") {
		t.Fatalf("a stop with no progress did not end the segment: %v", err)
	}
}

// noWait is the pace of a test that does not model time.
func noWait(time.Duration) error { return nil }

// sharedNode is one node for every segment of a lease: it deletes at most budget names per minute,
// and a wait of a minute refills it. A run with the budget used up stops before any name, so it
// deletes nothing: the state that made the cleanup stop at one place on every rerun (SG26b).
type sharedNode struct {
	held   map[string]bool
	budget int
	full   int
	minute int
}

func (n *sharedNode) delete(_ context.Context, names []string) ([]string, error) {
	var deleted []string
	var after string
	for _, name := range names {
		if !n.held[name] {
			after = name
			continue
		}
		if n.budget == 0 {
			return deleted, &tenantobjects.StoppedError{After: after, Err: status.Error(codes.ResourceExhausted, "the node serves ten pages a minute")}
		}
		n.budget--
		delete(n.held, name)
		deleted = append(deleted, name)
		after = name
	}
	return deleted, nil
}

func (n *sharedNode) wait(time.Duration) error {
	n.minute++
	n.budget = n.full
	return nil
}

// SG26b: with thirty segments, one cleanup of the node empties every segment, not only the first ones,
// and a second run finds nothing left.
func TestCleanupOfThirtySegmentsEmptiesThemAll(t *testing.T) {
	bySegment := map[string][]string{}
	var segments []string
	held := map[string]bool{}
	for seg := 0; seg < 30; seg++ {
		segment := fmt.Sprintf("observation/42/stdout/%032x", seg)
		segments = append(segments, segment)
		for i := 0; i < 400; i++ {
			name := fmt.Sprintf("%s/head-%020d-none.head", segment, i)
			bySegment[segment] = append(bySegment[segment], name)
			held[name] = true
		}
	}
	node := &sharedNode{held: held, budget: 2_500, full: 2_500}
	var out, errs strings.Builder
	for run := 0; run < 2; run++ {
		if err := deleteAllSegments(context.Background(), node.delete, segments, bySegment, node.wait, "node", &out, &errs); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
	}
	if len(node.held) != 0 {
		t.Fatalf("%d names are still held after two runs", len(node.held))
	}
	if got := strings.Count(out.String(), ": deleted "); got != 30*400 {
		t.Fatalf("%d deletions printed, want %d", got, 30*400)
	}
	if node.minute < 4 {
		t.Fatalf("12,000 names at 2,500 a minute need several paces; the test paced %d times", node.minute)
	}
}

// SG26c: a node that is down or refuses ends the segment after a few stops; it is not waited out a
// minute each time, as the pace is.
func TestAnotherStopEndsTheSegmentAfterFewTries(t *testing.T) {
	down := func(context.Context, []string) ([]string, error) {
		return nil, &tenantobjects.StoppedError{Err: status.Error(codes.Unavailable, "the node is down")}
	}
	waits := 0
	wait := func(time.Duration) error { waits++; return nil }
	var out, errs strings.Builder
	err := deleteSegmentUntilDone(context.Background(), down, []string{"observation/42/stdout/x/head-1.head"}, wait, "node", &out, &errs)
	if err == nil || !strings.Contains(err.Error(), "not the pace") {
		t.Fatalf("a down node did not end the segment: %v", err)
	}
	if waits != 0 {
		t.Fatalf("a down node was waited out %d times", waits)
	}
}

// SG18: a stream that started and never wrote has a start head covering nothing; the report says
// "started, silent", and not "no head".
func TestReportHeadsSaysStartedSilentForAStartHead(t *testing.T) {
	var out strings.Builder
	start := observationbatch.Head{Height: 1_000}
	reportHeads(&out, []observationbatch.Head{start}, 0, logReport{}, 1_010)
	if !strings.Contains(out.String(), "started at height 1000 and has recorded no batch: silent") {
		t.Fatalf("a start head reads as: %q", out.String())
	}
	var none strings.Builder
	reportHeads(&none, nil, 0, logReport{}, 1_010)
	if !strings.Contains(none.String(), "never started, or a head that is withheld") {
		t.Fatalf("no head reads as: %q", none.String())
	}
}
