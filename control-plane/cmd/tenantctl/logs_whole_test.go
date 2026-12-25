package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
)

// wholeFixture is a lease with one segment, signed in Go: the batches and heads of checkStreams, read whole,
// against a small chain served over HTTP.
type wholeFixture struct {
	t         *testing.T
	srv       *httptest.Server
	genesis   [32]byte
	seg       [16]byte
	key       *compositesig.PrivateKey // the key in force
	retired   *compositesig.PrivateKey // a key of an earlier counter
	recipient *hybridkem.PublicKey
	private   *hybridkem.PrivateKey
	pin       string
	finalized uint64
}

// chainHash is the block hash of the test chain at a height: the height in the first byte.
func chainHash(height uint64) [32]byte {
	var h [32]byte
	h[0] = byte(height)
	return h
}

func newWholeFixture(t *testing.T, finalized uint64) *wholeFixture {
	t.Helper()
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	retired, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	recipient, private, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &wholeFixture{t: t, genesis: [32]byte{7}, seg: [16]byte{1}, key: key, retired: retired,
		recipient: recipient, private: private, pin: filepath.Join(t.TempDir(), "pin.json"), finalized: finalized}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		var result any
		switch req.Method {
		case "chain_getFinalizedHead":
			result = "0x" + strings.Repeat("ab", 32)
		case "chain_getHeader":
			result = map[string]string{"number": fmt.Sprintf("0x%x", finalized)}
		case "chain_getBlockHash":
			height := uint64(req.Params[0].(float64))
			hash := chainHash(height)
			result = "0x" + fmt.Sprintf("%x", hash[:])
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
		w.Write(resp)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *wholeFixture) label(stream observationbatch.Stream) string {
	label, err := streamLabel(stream)
	if err != nil {
		f.t.Fatal(err)
	}
	return label
}

// batch seals records first..last on a stream and returns the named content of it, served by the nodes.
func (f *wholeFixture) batch(stream observationbatch.Stream, first, last uint64, nodes ...string) (namedContents, observationbatch.Sealed) {
	f.t.Helper()
	var records []observationbatch.Record
	for seq := first; seq <= last; seq++ {
		records = append(records, observationbatch.Record{Sequence: seq, ReceivedAtMs: seq, Payload: []byte(fmt.Sprintf("line %d", seq))})
	}
	h := observationbatch.Header{LeaseID: 7, Stream: stream, FirstSequence: first, LastSequence: last, Segment: observationbatch.Segment{ID: f.seg}}
	sealed, err := observationbatch.Seal(f.recipient, f.genesis, f.key, h, [32]byte{}, records, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	blob, err := observationbatch.MarshalSealed(sealed)
	if err != nil {
		f.t.Fatal(err)
	}
	name := fmt.Sprintf("observation/7/%s/%x/%020d.sealed", f.label(stream), f.seg, first)
	return namedContents{Name: name, Versions: []version{{Data: blob, Nodes: nodes}}}, sealed
}

// head signs a head of a stream with the key; the block hash is the chain's unless wrongHash is set.
func (f *wholeFixture) head(key *compositesig.PrivateKey, stream observationbatch.Stream, height, coverLast uint64, link [32]byte, wrongHash bool, nodes ...string) namedContents {
	f.t.Helper()
	hash := chainHash(height)
	if wrongHash {
		hash[1] ^= 0xff
	}
	h := observationbatch.Head{LeaseID: 7, Stream: stream, Segment: f.seg, Covered: &observationbatch.HeadCover{LastSequence: coverLast, Link: link},
		Height: height, Genesis: f.genesis, BlockHash: hash}
	blob, err := observationbatch.EncodeHead(h, key)
	if err != nil {
		f.t.Fatal(err)
	}
	name := fmt.Sprintf("observation/7/%s/%x/head-%020d-%020d.head", f.label(stream), f.seg, height, coverLast)
	return namedContents{Name: name, Versions: []version{{Data: blob, Nodes: nodes}}}
}

func (f *wholeFixture) sigs(retired bool) leaseSignatures {
	signers := []keyedSigner{{composite: f.key.PublicKey(), counter: 2}}
	if retired {
		signers = append(signers, keyedSigner{composite: f.retired.PublicKey(), counter: 1})
	}
	return leaseSignatures{leaseID: 7, genesis: f.genesis, signers: signers, counter: 2, observationKey: f.private,
		in: leaseKeyInputs{chainRPC: f.srv.URL, pinPath: f.pin}}
}

// run reads the contents the way runLogsLease does: the head gaps come from the contents and the nodes that
// did not answer. It returns the incomplete reasons and the hard error.
func (f *wholeFixture) run(contents leaseContents, unanswered []string, retired bool) ([]string, error) {
	f.t.Helper()
	var out bytes.Buffer
	_ = out
	return f.sigs(retired).checkStreams(contents, unanswered, leaseLogStreams...)
}

func (f *wholeFixture) progress() progressFile {
	f.t.Helper()
	file, err := readProgress(progressPath(f.pin))
	if err != nil {
		f.t.Fatal(err)
	}
	return file
}

func (f *wholeFixture) point(stream observationbatch.Stream) *verifiedPoint {
	f.t.Helper()
	return findPoint(f.progress(), hexOf(f.genesis), 7, f.label(stream))
}

const wholeStdout = observationbatch.StreamStdout

// The clean read: a batch to sequence 2 and a head at height 40 covering it, served by two nodes.
func TestWholeRunCleanRead(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1", "n2:1")
	link := observationbatch.Link(sealed)
	h := f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1", "n2:1")
	contents := leaseContents{Names: []namedContents{b, h}}
	incomplete, err := f.run(contents, nil, false)
	if err != nil {
		t.Fatalf("a clean read is a hard error: %v", err)
	}
	for _, reason := range incomplete {
		// A live stream has no closing record yet: that is the only reason a clean read may give.
		if !strings.Contains(reason, "no closing record") {
			t.Fatalf("a clean read has a reason: %v", incomplete)
		}
	}
	p := f.point(wholeStdout)
	if p == nil || p.LastSequence != 2 || p.HeadHeight != 90 || len(p.Holders) != 2 {
		t.Fatalf("the clean read was not saved: %+v", p)
	}
}

// a head that covers past the verified batches is a reason, not an alarm, and the progress stays at the batches.
func TestWholeRunCutIsAReason(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	h := f.head(f.key, wholeStdout, 90, 5, observationbatch.Link(sealed), false, "n1:1")
	incomplete, err := f.run(leaseContents{Names: []namedContents{b, h}}, nil, false)
	if err != nil {
		t.Fatalf("a cut is a hard error: %v", err)
	}
	if !containsText(incomplete, "tail is not verified") {
		t.Fatalf("the cut is not a reason: %v", incomplete)
	}
}

// a head that disagrees with the verified batch at its sequence is a hard error.
func TestWholeRunOtherLinkIsAHardError(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, _ := f.batch(wholeStdout, 0, 2, "n1:1")
	h := f.head(f.key, wholeStdout, 90, 2, [32]byte{0xee}, false, "n1:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, h}}, nil, false); err == nil {
		t.Fatal("a head with another link at the verified sequence passed")
	}
}

// a signed head the chain does not confirm is a reason with its evidence kept, not a hard alarm.
func TestWholeRunOffChainIsAReasonWithEvidence(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	h := f.head(f.key, wholeStdout, 90, 2, observationbatch.Link(sealed), true, "n1:1")
	incomplete, err := f.run(leaseContents{Names: []namedContents{b, h}}, nil, false)
	if err != nil {
		t.Fatalf("an off-chain head is a hard error: %v", err)
	}
	if !containsText(incomplete, "not the block of the chain") {
		t.Fatalf("the off-chain head is not a reason: %v", incomplete)
	}
	evidence, _ := filepath.Glob(filepath.Join(filepath.Dir(f.pin), "logs-evidence-7", "*off-chain*"))
	if len(evidence) != 1 {
		t.Fatalf("the off-chain head's bytes are not kept: %v", evidence)
	}
}

// two different links for one covered sequence under the key in force, both on the chain, are a hard error.
func TestWholeRunContradictingLinksAtOneSequenceAreAHardError(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	link := observationbatch.Link(sealed)
	a := f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")
	c := f.head(f.key, wholeStdout, 91, 2, [32]byte{0xdd}, false, "n2:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, a, c}}, nil, false); err == nil {
		t.Fatal("two links for one covered sequence passed")
	}
}

// a holder that stays silent explains a lower head: a reason, nothing lowered, no alarm.
func TestWholeRunSilentHolderIsAReason(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1", "n2:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	// Now n1 lists the head and does not give it, and n2 has only a lower head.
	silentHead := f.head(f.key, wholeStdout, 90, 2, link, false)
	silentHead.Unserved = []string{"n1:1"}
	silentHead.Versions = nil // listed by n1, nothing served
	low := f.head(f.key, wholeStdout, 20, 2, link, false, "n2:1")
	incomplete, err := f.run(leaseContents{Names: []namedContents{b, silentHead, low}}, nil, false)
	if err != nil {
		t.Fatalf("a silent holder alarmed: %v", err)
	}
	if !containsText(incomplete, "holders n1:1 are silent") {
		t.Fatalf("the silent holder is not named: %v", incomplete)
	}
	if p := f.point(wholeStdout); p.HeadHeight != 90 {
		t.Fatalf("the saved head was lowered to %d", p.HeadHeight)
	}
}

// a holder that answers without its head is a rollback: a hard alarm, the progress is kept.
func TestWholeRunHolderAnsweringWithoutItsHeadIsARollback(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1", "n2:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	// n1 answers the batch and no head; n2 has a lower head.
	low := f.head(f.key, wholeStdout, 20, 2, link, false, "n2:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, low}}, nil, false); err == nil {
		t.Fatal("a holder that answered without its head did not alarm")
	}
}

// every holder silent at once is explained; the progress keeps its head and holders.
func TestWholeRunAllHoldersDownIsExplained(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	silentHead := f.head(f.key, wholeStdout, 90, 2, link, false)
	silentHead.Unserved = []string{"n1:1"}
	silentHead.Versions = nil // listed by n1, nothing served
	incomplete, err := f.run(leaseContents{Names: []namedContents{silentHead}}, nil, false)
	if err != nil {
		t.Fatalf("all holders down alarmed: %v", err)
	}
	if !containsText(incomplete, "holders n1:1 are silent") {
		t.Fatalf("the silence is not a reason: %v", incomplete)
	}
	if p := f.point(wholeStdout); p.HeadHeight != 90 || p.LastSequence != 2 {
		t.Fatalf("the saved progress moved: %+v", p)
	}
}

// after a rotation, a holder that still serves the saved head under the retired key keeps it: no alarm.
func TestWholeRunRotationKeepsTheSavedHead(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	retiredHead := f.head(f.retired, wholeStdout, 90, 2, link, false, "n1:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, retiredHead}}, nil, true); err != nil {
		t.Fatalf("a rotation alarmed: %v", err)
	}
}

// the folder holds both streams: a stderr head is not counted against stdout.
func TestWholeRunBothStreamsAreReadApart(t *testing.T) {
	f := newWholeFixture(t, 100)
	bo, so := f.batch(wholeStdout, 0, 2, "n1:1")
	be, se := f.batch(observationbatch.StreamStderr, 0, 1, "n1:1")
	ho := f.head(f.key, wholeStdout, 90, 2, observationbatch.Link(so), false, "n1:1")
	he := f.head(f.key, observationbatch.StreamStderr, 90, 1, observationbatch.Link(se), false, "n1:1")
	if _, err := f.run(leaseContents{Names: []namedContents{bo, be, ho, he}}, nil, false); err != nil {
		t.Fatalf("two streams alarmed: %v", err)
	}
	if f.point(wholeStdout) == nil || f.point(observationbatch.StreamStderr) == nil {
		t.Fatal("a stream was not saved")
	}
}

func containsText(list []string, text string) bool {
	for _, s := range list {
		if strings.Contains(s, text) {
			return true
		}
	}
	return false
}

var _ = os.Stdout

// a head signed again at the same height, or heads covering different sequences at one height, are honest.
func TestWholeRunHeadsSignedTwiceAtOneHeightAreHonest(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1", "n2:1")
	link := observationbatch.Link(sealed)
	first := f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")
	again := f.head(f.key, wholeStdout, 90, 2, link, false, "n2:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, first, again}}, nil, false); err != nil {
		t.Fatalf("the same head signed twice alarmed: %v", err)
	}
}

func TestWholeRunHeadsCoveringDifferentSequencesAtOneHeightAreHonest(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1", "n2:1")
	link := observationbatch.Link(sealed)
	a := f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")
	c := f.head(f.key, wholeStdout, 90, 1, [32]byte{0xdd}, false, "n2:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, a, c}}, nil, false); err != nil {
		t.Fatalf("heads covering sequences 2 and 1 at one height alarmed: %v", err)
	}
}

// after a rotation the saved head is found among every head the node served under the retired key.
func TestWholeRunSavedHeadUnderRetiredKeyIsFoundBehindANewerOne(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	link := observationbatch.Link(sealed)
	if _, err := f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 40, 2, link, false, "n1:1")}}, nil, false); err != nil {
		t.Fatalf("first read: %v", err)
	}
	old := f.head(f.retired, wholeStdout, 40, 2, link, false, "n1:1")
	newer := f.head(f.retired, wholeStdout, 60, 2, link, false, "n1:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, old, newer}}, nil, true); err != nil {
		t.Fatalf("the saved head under the retired key alarmed behind a newer one: %v", err)
	}
}

// silent saved holders explain a stream whose batches a newer head's node does not serve.
func TestWholeRunSilentHoldersExplainANewerHeadElsewhere(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	silentHead := f.head(f.key, wholeStdout, 90, 2, link, false)
	silentHead.Unserved = []string{"n1:1"}
	silentHead.Versions = nil
	newer := f.head(f.key, wholeStdout, 95, 2, link, false, "n2:1")
	incomplete, err := f.run(leaseContents{Names: []namedContents{silentHead, newer}}, nil, false)
	if err != nil {
		t.Fatalf("a silent holder with a newer head elsewhere alarmed: %v", err)
	}
	if !containsText(incomplete, "holders n1:1 are silent") {
		t.Fatalf("the silent holder is not named: %v", incomplete)
	}
}

// a node that answers with the batches and one junk head name is not silent: its rollback alarms.
func TestWholeRunJunkHeadNameDoesNotMakeAHolderSilent(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1", "n2:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	junk := namedContents{Name: fmt.Sprintf("observation/7/%s/%x/head-%020d-%020d.head", f.label(wholeStdout), f.seg, 999, 2), Rejected: []string{"n1:1"}}
	low := f.head(f.key, wholeStdout, 20, 2, link, false, "n2:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, junk, low}}, nil, false); err == nil {
		t.Fatal("a holder that answered with a junk head name was taken for silent")
	}
}

// a read with every holder silent and no batch still counts toward the replacement notice.
func TestWholeRunSilentRunIsSavedWithoutBatches(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	silentHead := f.head(f.key, wholeStdout, 90, 2, link, false)
	silentHead.Unserved = []string{"n1:1"}
	silentHead.Versions = nil
	if _, err := f.run(leaseContents{Names: []namedContents{silentHead}}, nil, false); err != nil {
		t.Fatalf("all holders down alarmed: %v", err)
	}
	if p := f.point(wholeStdout); p.SilentRuns != 1 {
		t.Fatalf("the silent run is not saved: %d", p.SilentRuns)
	}
}
