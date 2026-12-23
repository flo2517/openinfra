package networkvalidator

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

var errTestRead = errors.New("live-provider read failed")

// RR5b: the recent-record shortcut keys on the last successful read, not on the
// record's signed_at. A record signed an hour ago that arrived a moment ago is
// not read again; the same record read five minutes ago is.
func TestRecentShortcutKeysOnTheLastRead(t *testing.T) {
	signer := rrKey(21)
	account := accountOf(signer)
	var gets atomic.Int32
	box := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-3600, "203.0.113.40:7443"), &gets)
	reader := readerAt(t, rrNow, box.URL)
	clock := time.Unix(int64(rrNow), 0)
	reader.now = func() time.Time { return clock }

	if _, source := reader.Endpoint(context.Background(), account, true); source != SourceRecord {
		t.Fatalf("first read: source %v, want SourceRecord", source)
	}
	if gets.Load() != 1 {
		t.Fatalf("first read made %d GETs, want 1", gets.Load())
	}

	clock = clock.Add(4 * time.Minute)
	if _, source := reader.Endpoint(context.Background(), account, true); source != SourceRecord {
		t.Fatalf("within the window: source %v, want SourceRecord", source)
	}
	if gets.Load() != 1 {
		t.Fatalf("within five minutes of the last read the record must not be read again: %d GETs", gets.Load())
	}

	clock = clock.Add(2 * time.Minute)
	if _, source := reader.Endpoint(context.Background(), account, true); source != SourceRecord {
		t.Fatalf("after the window: source %v, want SourceRecord", source)
	}
	if gets.Load() != 2 {
		t.Fatalf("six minutes after the last read the mailbox must be asked again: %d GETs", gets.Load())
	}
}

// RR8: a failed live-set read keeps the last good set; a good read replaces it.
// Before any good read the set is empty.
func TestFailedLiveReadKeepsTheLastGoodSet(t *testing.T) {
	ls := newLiveState()
	now := time.Unix(int64(rrNow), 0)
	good := map[[32]byte]uint8{{1}: 2, {2}: 1}
	ls.update(nil, errTestRead, now)
	if len(ls.set) != 0 {
		t.Fatalf("a failed first read must leave the set empty, has %d", len(ls.set))
	}
	ls.update(good, nil, now)
	if len(ls.set) != 2 {
		t.Fatalf("a good read must set the live providers, has %d", len(ls.set))
	}
	ls.update(nil, errTestRead, now.Add(time.Minute))
	if len(ls.set) != 2 || ls.set[[32]byte{1}] != 2 {
		t.Fatalf("a failed read must keep the last good set, has %v", ls.set)
	}
	ls.update(map[[32]byte]uint8{{3}: 1}, nil, now.Add(2*time.Minute))
	if len(ls.set) != 1 {
		t.Fatalf("a good read must replace the set, has %d", len(ls.set))
	}
}

// RR9b: a provider counts as recently live for ten minutes after it entered the
// live set, and the stamp survives a failed read.
func TestRecentlyLiveWindowIsTenMinutesFromEntry(t *testing.T) {
	ls := newLiveState()
	now := time.Unix(int64(rrNow), 0)
	p := [32]byte{5}
	ls.update(map[[32]byte]uint8{p: 2}, nil, now)
	if !ls.recentlyLive(p, now.Add(9*time.Minute)) {
		t.Fatal("nine minutes after entry the provider is recently live")
	}
	ls.update(nil, errTestRead, now.Add(9*time.Minute))
	if ls.recentlyLive(p, now.Add(11*time.Minute)) != false {
		t.Fatal("eleven minutes after entry it is no longer recently live")
	}
}

// RR9b: the scoring rule. Only a live, established provider whose every mailbox
// answered 404 is scored failed; a provider that just became live, a provider not
// live, and any other error are not.
func TestOnlyAnEstablishedProviderWithNoRecordIsScoredFailed(t *testing.T) {
	if !scoredFailedForNoRecord(errNoSignedRecord, true, false) {
		t.Fatal("a live, established provider with no record must be scored failed")
	}
	if scoredFailedForNoRecord(errNoSignedRecord, true, true) {
		t.Fatal("a provider that only just became live must not be scored failed")
	}
	if scoredFailedForNoRecord(errNoSignedRecord, false, false) {
		t.Fatal("a provider that is not live must not be scored failed")
	}
	if scoredFailedForNoRecord(errTestRead, true, false) {
		t.Fatal("any other error must not be scored failed")
	}
}

// RR9: with the dashboard fallback off, a live provider whose every mailbox answered
// 404 is not dialed, and the error says it has no signed record (the run loop
// scores that failed, see scoredFailedForNoRecord). The dashboard is not asked.
func TestLiveProviderWithNoRecordIsNotDialedWithTheFallbackOff(t *testing.T) {
	signer := rrKey(22)
	account := accountOf(signer)
	var mailboxGets, dashboardHits atomic.Int32
	box := fakeMailbox(t, accountOf(rrKey(23)), nil, &mailboxGets)
	dash := dashboardFor(t, account, "198.51.100.3:7443", &dashboardHits)
	client := clientFor(t, dash.URL, readerAt(t, rrNow, box.URL))
	client.config.NoDashboardFallback = true

	_, err := client.ChallengeAccount(context.Background(), account, true, blockchainbridge.DimensionCompute)
	if !errors.Is(err, errNoSignedRecord) {
		t.Fatalf("err = %v, want errNoSignedRecord (every mailbox answered 404)", err)
	}
	if dashboardHits.Load() != 0 {
		t.Fatalf("the dashboard must not be asked with the fallback off, asked %d times", dashboardHits.Load())
	}

	// A provider the chain does not list is still not attempted at all.
	if _, err := client.ChallengeAccount(context.Background(), account, false, blockchainbridge.DimensionCompute); err == nil {
		t.Fatal("a provider that is neither Verified nor Active must not be attempted")
	}
}

// RR9b: every mailbox down (no answer at all) with the fallback off: nothing is
// scored and nothing is dialed. The error is not errNoSignedRecord, so the run loop
// does not score it failed.
func TestEveryMailboxDownSendsNoScore(t *testing.T) {
	signer := rrKey(24)
	account := accountOf(signer)
	var dashboardHits atomic.Int32
	dash := dashboardFor(t, account, "198.51.100.4:7443", &dashboardHits)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close() // nothing listens any more: connection refused
	client := clientFor(t, dash.URL, readerAt(t, rrNow, downURL))
	client.config.NoDashboardFallback = true

	_, err := client.ChallengeAccount(context.Background(), account, true, blockchainbridge.DimensionCompute)
	if err == nil {
		t.Fatal("with every mailbox down there must be no result, not a scored one")
	}
	if errors.Is(err, errNoSignedRecord) {
		t.Fatal("a mailbox that is down is not a 404: the provider must not be scored failed")
	}
	if dashboardHits.Load() != 0 {
		t.Fatalf("the dashboard must not be asked with the fallback off, asked %d times", dashboardHits.Load())
	}
}
