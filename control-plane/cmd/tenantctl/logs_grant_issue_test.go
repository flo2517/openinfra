package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// the part's not_after is blocks left x 3 s plus a tenth, capped at thirty days.
func TestTheNotAfterIsBlocksAtThreeSecondsPlusATenthCappedAtThirtyDays(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	got, err := logNotAfter(now, 1_000+100, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(now.Add(330 * time.Second).Unix()); got != want {
		t.Fatalf("not_after %d, want %d (100 blocks = 330 s)", got, want)
	}
	long, err := logNotAfter(now, 1_000+10_000_000, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(now.Add(tenantobjects.MaxGrantLifetime).Unix()); long != want {
		t.Fatalf("a long grant is not capped at thirty days: %d, want %d", long, want)
	}
	if _, err := logNotAfter(now, 1_000, 1_000); err == nil {
		t.Fatal("a grant at its expiry height was turned into a part")
	}
}

// testPlan is a plan with two mailboxes and a fresh key set. The mailboxes are served by the test.
func testPlan(t *testing.T, mailboxes []string) logGrantPlan {
	t.Helper()
	storage := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))
	key, err := tenantobjects.NewGrantKey(storage, bytes.Repeat([]byte{0x32}, compositesig.MLDSASeedSize))
	if err != nil {
		t.Fatal(err)
	}
	recipient, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	observation, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	consumer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
	return logGrantPlan{
		Genesis:     acct(9),
		Lease:       7,
		Provider:    acct(1),
		LeaseEnd:    5_000,
		Finalized:   1_000,
		Now:         time.Unix(1_000_000, 0),
		Records:     []storagerecord.Record{rec(2), rec(3)},
		Want:        2,
		DayBytes:    1 << 30,
		TotalBytes:  1 << 33,
		Key:         key,
		Consumer:    consumer,
		Account:     [32]byte(consumer.Public().(ed25519.PublicKey)),
		Recipient:   recipient,
		Observation: observation,
		Mailboxes:   mailboxes,
		CopyPath:    filepath.Join(t.TempDir(), "grant.copy"),
		RecordPath:  filepath.Join(t.TempDir(), "logs-record-7.json"),
	}
}

// and : the copy is on disk before the first PUT, and both mailboxes take the part.
func TestTheCopyIsOnDiskBeforeTheFirstPut(t *testing.T) {
	var puts atomic.Int32
	var copyExisted atomic.Bool
	var copyPath string
	serve := func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(copyPath); err == nil {
			copyExisted.Store(true)
		}
		puts.Add(1)
		w.WriteHeader(http.StatusCreated)
	}
	a := httptest.NewServer(http.HandlerFunc(serve))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(serve))
	defer b.Close()

	p := testPlan(t, []string{a.URL, b.URL})
	copyPath = p.CopyPath
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if puts.Load() != 2 {
		t.Fatalf("%d PUTs, want one to each mailbox", puts.Load())
	}
	if !copyExisted.Load() {
		t.Fatal("a PUT arrived before the grant copy was on disk")
	}
	blob, err := os.ReadFile(p.CopyPath)
	if err != nil || !bytes.Contains(blob, []byte(`"expiry_height"`)) {
		t.Fatalf("the copy is missing its expiry: %v", err)
	}
}

// A mailbox that refuses the part fails the grant: the caller takes the after-placement path.
func TestAMailboxThatRefusesFailsTheGrant(t *testing.T) {
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer refuse.Close()
	if err := issueLogGrant(context.Background(), testPlan(t, []string{refuse.URL})); err == nil {
		t.Fatal("a refused grant passed")
	}
}

// Zero limits, one node and an expired lease issue nothing: no PUT is sent.
func TestNothingIsSentForZeroLimitsOneNodeOrAnEndedLease(t *testing.T) {
	var puts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		puts.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	zero := testPlan(t, []string{srv.URL})
	zero.DayBytes = 0
	if err := issueLogGrant(context.Background(), zero); err == nil {
		t.Fatal("a zero day limit passed")
	}
	one := testPlan(t, []string{srv.URL})
	one.Records = []storagerecord.Record{rec(2)}
	if err := issueLogGrant(context.Background(), one); err == nil {
		t.Fatal("one node passed")
	}
	ended := testPlan(t, []string{srv.URL})
	ended.Finalized = ended.LeaseEnd + tenantobjects.WriteGrantExpiryBlocks + 1
	if err := issueLogGrant(context.Background(), ended); err == nil {
		t.Fatal("an ended lease passed")
	}
	if puts.Load() != 0 {
		t.Fatalf("%d PUTs were sent for refused grants", puts.Load())
	}
}
