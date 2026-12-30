package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantlogs"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// The record the grant writes is what the reader loads: submit's own output, read back with nothing written by hand.
func TestTheGrantWritesARecordTheReaderLoads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	p := testPlan(t, []string{srv.URL})
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	rec, err := tenantlogs.Load(p.RecordPath)
	if err != nil {
		t.Fatalf("the reader cannot load the record: %v", err)
	}
	lease, err := rec.Lease()
	if err != nil {
		t.Fatal(err)
	}
	if lease.LeaseID != p.Lease || lease.Provider != hex.EncodeToString(p.Provider[:]) ||
		lease.GrantKeyID != p.Key.ID() || lease.Genesis != hex.EncodeToString(p.Genesis[:]) {
		t.Fatalf("the lease entry does not hold what the grant was made under: %+v", lease)
	}
	nodes, err := rec.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) < 2 {
		t.Fatalf("%d nodes in the record, the reader needs at least two", len(nodes))
	}
	for _, n := range nodes {
		if _, err := tenantobjects.ParseNodeAddress(n.Account + "@" + n.HostPort); err != nil {
			t.Fatalf("the reader cannot parse a recorded node: %v", err)
		}
	}
}

// The record is on disk before the first PUT so a grant that was sent is always findable.
func TestTheRecordIsOnDiskBeforeTheFirstPut(t *testing.T) {
	var recordExisted atomic.Bool
	var recordPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(recordPath); err == nil {
			recordExisted.Store(true)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	p := testPlan(t, []string{srv.URL})
	recordPath = p.RecordPath
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !recordExisted.Load() {
		t.Fatal("a PUT arrived before the lease record was on disk")
	}
}

// A rerun with the same nodes writes nothing new, and a record of another lease is refused with no PUT.
func TestARerunContinuesTheRecordAndAnotherLeaseIsRefused(t *testing.T) {
	var puts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		puts.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	p := testPlan(t, []string{srv.URL})
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(p.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatalf("a rerun with the same nodes: %v", err)
	}
	after, err := os.ReadFile(p.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("a rerun with the same nodes changed the record")
	}

	other := testPlan(t, []string{srv.URL})
	other.RecordPath = p.RecordPath
	other.Lease = 8
	puts.Store(0)
	if err := issueLogGrant(context.Background(), other); err == nil || !strings.Contains(err.Error(), "another lease") {
		t.Fatalf("a record of lease 7 was used for lease 8: %v", err)
	}
	if puts.Load() != 0 {
		t.Fatalf("%d PUTs for a refused lease, want none", puts.Load())
	}
}

// The first read keeps the statement it verified; the same counter and key is nothing new, a new counter is
// appended with no flag, and the same counter with another key is refused.
func TestTheVerifiedStatementIsKeptOnceAndRotationsAppend(t *testing.T) {
	p := testPlanWithNoPut(t, testPlan(t, nil))
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	first := verifiedStatement{Raw: []byte{0xff, 0x00, 0x81, 0x7f}, Counter: 1, Key: []byte{1, 2, 3}}
	if err := keepStatement(p.RecordPath, mustLoad(t, p.RecordPath), first); err != nil {
		t.Fatalf("the first read keeps its statement: %v", err)
	}
	if err := keepStatement(p.RecordPath, mustLoad(t, p.RecordPath), first); err != nil {
		t.Fatalf("the same statement on a later read: %v", err)
	}
	rotated := verifiedStatement{Raw: []byte{0x10, 0xfe}, Counter: 2, Key: []byte{4, 5, 6}}
	if err := keepStatement(p.RecordPath, mustLoad(t, p.RecordPath), rotated); err != nil {
		t.Fatalf("a rotation appends with no flag: %v", err)
	}
	clash := verifiedStatement{Raw: []byte{0x42}, Counter: 1, Key: []byte{9, 9, 9}}
	if err := keepStatement(p.RecordPath, mustLoad(t, p.RecordPath), clash); err == nil {
		t.Fatal("counter 1 under another key was accepted")
	}
	bodies, err := mustLoad(t, p.RecordPath).StatementBodies()
	if err != nil || len(bodies) != 2 {
		t.Fatalf("two counters are kept: %v %+v", err, bodies)
	}
	raw, err := base64.StdEncoding.DecodeString(bodies[0].Statement)
	if err != nil || !bytes.Equal(raw, first.Raw) {
		t.Fatalf("the kept bytes are the verified bytes, not text: %x %v", raw, err)
	}
}

func mustLoad(t *testing.T, path string) tenantlogs.Record {
	t.Helper()
	rec, err := tenantlogs.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// testPlanWithNoPut returns the plan with a mailbox that accepts every PUT.
func testPlanWithNoPut(t *testing.T, p logGrantPlan) logGrantPlan {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	p.Mailboxes = []string{srv.URL}
	return p
}

// The chain's view of the lease, for the check of the record against it, in any state.
func lookupReturning(lease tenantclient.FinalizedLease, found bool, err error) leaseLookup {
	return func(context.Context, uint64) (tenantclient.FinalizedLease, bool, error) { return lease, found, err }
}

// The record is checked against the chain's provider, consumer and genesis in any lease state. An absent lease is
// read alone and said so, and a failed read refuses.
func TestTheRecordIsCheckedAgainstTheChainInAnyState(t *testing.T) {
	p := testPlanWithNoPut(t, testPlan(t, nil))
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	rec := mustLoad(t, p.RecordPath)
	chainLease := tenantclient.FinalizedLease{Provider: p.Provider}
	copy(chainLease.Consumer[:], p.Consumer.Public().(ed25519.PublicKey))
	ctx := context.Background()

	if absent, err := checkRecordAgainstChain(ctx, lookupReturning(chainLease, true, nil), p.Genesis, rec, p.Lease); err != nil || absent {
		t.Fatalf("a matching lease is read: absent=%v err=%v", absent, err)
	}
	for _, state := range []byte{0, 1, 2, 3} {
		l := chainLease
		l.State = state
		if _, err := checkRecordAgainstChain(ctx, lookupReturning(l, true, nil), p.Genesis, rec, p.Lease); err != nil {
			t.Fatalf("a matching lease in state %d is read: %v", state, err)
		}
	}
	if absent, err := checkRecordAgainstChain(ctx, lookupReturning(tenantclient.FinalizedLease{}, false, nil), p.Genesis, rec, p.Lease); err != nil || !absent {
		t.Fatalf("an absent lease is read alone and said so: absent=%v err=%v", absent, err)
	}
	otherProvider := chainLease
	otherProvider.Provider = acct(44)
	otherConsumer := chainLease
	otherConsumer.Consumer = acct(45)
	endedOther := otherConsumer
	endedOther.State = 3
	cases := map[string]struct {
		lookup  leaseLookup
		genesis [32]byte
	}{
		"an over lease of another provider":  {lookupReturning(otherProvider, true, nil), p.Genesis},
		"an ended lease of another consumer": {lookupReturning(endedOther, true, nil), p.Genesis},
		"another genesis":                    {lookupReturning(chainLease, true, nil), acct(10)},
		"a chain read that fails":            {lookupReturning(tenantclient.FinalizedLease{}, false, errors.New("chain down")), p.Genesis},
	}
	for name, c := range cases {
		if _, err := checkRecordAgainstChain(ctx, c.lookup, c.genesis, rec, p.Lease); err == nil {
			t.Fatalf("%s: the record was read", name)
		}
	}
}

// The read itself, from submit's own record to the printed lines, with one node down: the lines never say
// "complete" or "no logs" while a node is silent.
func TestTheReadFromSubmitsRecordNamesASilentNode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) }))
	defer srv.Close()
	p := testPlan(t, []string{srv.URL})
	p.Records = []storagerecord.Record{rec(2), rec(3)}
	p.Records[0].Address = "10.0.0.2:1"
	p.Records[1].Address = "10.0.0.3:1"
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	rec, err := tenantlogs.Load(p.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := rec.AllNodes()
	if err != nil || len(recorded) != 2 {
		t.Fatalf("the record names two nodes: %v %d", err, len(recorded))
	}
	var nodes []tenantobjects.NodeAddress
	for _, n := range recorded {
		address, err := tenantobjects.ParseNodeAddress(n.Account + "@" + n.HostPort)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, address)
	}
	answering, silent := nodes[0].HostPort, nodes[1].HostPort
	lister := fakeLister{names: map[string][]string{answering: {"observation/7/stdout/0001"}}}
	listings, err := listLease(context.Background(), lister, nodes, 7)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = reportLeaseListing(&out, 7, len(nodes), tenantlogs.Merge(listings), true)
	text := out.String()
	if !strings.Contains(text, "observation/7/stdout/0001") {
		t.Fatalf("the listed name is printed:\n%s", text)
	}
	if !strings.Contains(text, "node did not answer: "+silent) {
		t.Fatalf("the silent node is named:\n%s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "complete" || strings.Contains(text, "no logs") {
			t.Fatalf("the read says complete or no logs while a node is silent:\n%s", text)
		}
	}
	var exit exitCodeError
	if !errors.As(err, &exit) || exit.code != exitIncomplete {
		t.Fatalf("strict read with a silent node exits %d, want %d: %v", exit.code, exitIncomplete, err)
	}
}

// After a failed PUT the copy holds the frame that was sent: the next run sends those bytes again, and a second
// mailbox that refuses does not stop the first from taking the grant.
func TestAFailedGrantIsSentAgainAsTheSameFrame(t *testing.T) {
	var firstFrame, secondFrame []byte
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstFrame, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer refuse.Close()
	took := 0
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondFrame, _ = io.ReadAll(r.Body)
		took++
		w.WriteHeader(http.StatusCreated)
	}))
	defer ok.Close()
	p := testPlan(t, []string{refuse.URL, ok.URL})
	if err := issueLogGrant(context.Background(), p); err == nil {
		t.Fatal("a refused mailbox passed")
	}
	if took != 1 || len(firstFrame) == 0 {
		t.Fatalf("the second mailbox was not tried after the first refused (took %d)", took)
	}
	resend, _, err := copyToResend(p.CopyPath, 1_000, false)
	if err != nil || resend == nil {
		t.Fatalf("the copy holds no grant to send again: %v", err)
	}
	again := testPlan(t, []string{ok.URL})
	again.CopyPath = p.CopyPath
	again.RecordPath = p.RecordPath
	again.Resend = resend
	if err := issueLogGrant(context.Background(), again); err != nil {
		t.Fatalf("the grant is not sent again: %v", err)
	}
	if !bytes.Equal(secondFrame, firstFrame) {
		t.Fatal("the sent-again grant is not the frame that was sent first")
	}
}

// After the account changed its key, the new key's grant goes into the record the first key made, the record stays
// one the reader accepts, and the copy of the first key's grant is not sent again.
func TestAGrantAfterAKeyChangeContinuesTheRecord(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	before := testPlan(t, []string{srv.URL})
	account := before.Account
	if err := issueLogGrant(context.Background(), before); err != nil {
		t.Fatal(err)
	}

	next := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize))
	nextPublic := [32]byte(next.Public().(ed25519.PublicKey))
	grantKey, err := tenantobjects.NewGrantKey(next, bytes.Repeat([]byte{0x45}, compositesig.MLDSASeedSize))
	if err != nil {
		t.Fatal(err)
	}
	held, notAfter, err := copyToResend(before.CopyPath, 1_000, false)
	if err != nil || held == nil {
		t.Fatalf("the first grant's copy: %v %v", held, err)
	}
	if !sentUnder(*held, before.Genesis, before.Lease, account) || sentUnder(*held, before.Genesis, before.Lease, nextPublic) {
		t.Fatal("the copy is not told apart by the key that signed it")
	}

	for name, recordPath := range map[string]string{
		"the first key's record": before.RecordPath,
		"no record yet":          filepath.Join(t.TempDir(), "logs-record-7.json"),
	} {
		after := before
		after.Consumer, after.Key, after.PrevNotAfter, after.RecordPath = next, grantKey, notAfter, recordPath
		if err := issueLogGrant(context.Background(), after); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		lookup := func(context.Context, uint64) (tenantclient.FinalizedLease, bool, error) {
			return tenantclient.FinalizedLease{Provider: before.Provider, Consumer: account}, true, nil
		}
		if _, err := checkRecordAgainstChain(context.Background(), lookup, before.Genesis, mustLoad(t, recordPath), before.Lease); err != nil {
			t.Fatalf("%s: the reader refuses it: %v", name, err)
		}
	}

	// A key that is not another key of the account keeps the check on the grant key.
	other := before
	other.Key = grantKey
	if err := issueLogGrant(context.Background(), other); err == nil {
		t.Fatal("another grant key was taken with no key change")
	}
}

// A statement whose counter is below the record's highest is refused, with the pin file gone too: an older
// statement from a node that is behind or lies is never kept.
func TestAStatementBelowTheRecordsHighestCounterIsRefused(t *testing.T) {
	p := testPlanWithNoPut(t, testPlan(t, nil))
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	rotated := verifiedStatement{Raw: []byte{0x10, 0xfe}, Counter: 2, Key: []byte{4, 5, 6}}
	if err := keepStatement(p.RecordPath, mustLoad(t, p.RecordPath), rotated); err != nil {
		t.Fatalf("counter 2 is kept: %v", err)
	}
	older := verifiedStatement{Raw: []byte{0x01}, Counter: 1, Key: []byte{7, 7, 7}}
	if err := keepStatement(p.RecordPath, mustLoad(t, p.RecordPath), older); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("counter 1 below the record's highest 2 was accepted: %v", err)
	}
	bodies, err := mustLoad(t, p.RecordPath).StatementBodies()
	if err != nil || len(bodies) != 1 {
		t.Fatalf("the refused statement was written: %v %+v", err, bodies)
	}
}

// A renewal keeps the lease's nodes whatever the listing's order, and a node that is gone is replaced: the
// lease must not be left without a grant because one operator stopped.
func TestARenewalKeepsTheLeasesNodesAndReplacesOneThatIsGone(t *testing.T) {
	p := testPlanWithNoPut(t, testPlan(t, nil))
	first := p.Records
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	rec := func(b byte) storagerecord.Record {
		r := first[0]
		r.Account, r.Address = [32]byte{b}, fmt.Sprintf("192.0.2.%d:443", b)
		return r
	}
	accounts := func() map[string]bool {
		t.Helper()
		if err := issueLogGrant(context.Background(), p); err != nil {
			t.Fatal(err)
		}
		last, err := mustLoad(t, p.RecordPath).Nodes()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, n := range last.Nodes {
			out[n.Account] = true
		}
		return out
	}
	key := func(r storagerecord.Record) string { return hex.EncodeToString(r.Account[:]) }

	p.Records = []storagerecord.Record{rec(41), rec(42), first[1], rec(43), first[0]}
	for i := 0; i < 5; i++ {
		if got := accounts(); len(got) != 2 || !got[key(first[0])] || !got[key(first[1])] {
			t.Fatalf("the renewal moved the lease to %v", got)
		}
	}
	p.Records = []storagerecord.Record{rec(41), rec(42), first[1]}
	got := accounts()
	if len(got) != 2 || !got[key(first[1])] {
		t.Fatalf("one node gone: the grant names %v, want the one left and another", got)
	}
	// The one that came back does not push the present ones out.
	p.Records = append(p.Records, first[0])
	if again := accounts(); fmt.Sprint(again) != fmt.Sprint(got) {
		t.Fatalf("a node that came back moved the lease from %v to %v", got, again)
	}
}
