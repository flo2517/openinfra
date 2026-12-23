package networkvalidator

import (
	"context"
	"errors"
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
	kept := map[[32]byte]uint8{}
	good := map[[32]byte]uint8{{1}: 2, {2}: 1}
	kept = keepLiveSet(kept, nil, errTestRead)
	if len(kept) != 0 {
		t.Fatalf("a failed first read must leave the set empty, has %d", len(kept))
	}
	kept = keepLiveSet(kept, good, nil)
	if len(kept) != 2 {
		t.Fatalf("a good read must set the live providers, has %d", len(kept))
	}
	kept = keepLiveSet(kept, nil, errTestRead)
	if len(kept) != 2 || kept[[32]byte{1}] != 2 {
		t.Fatalf("a failed read must keep the last good set, has %v", kept)
	}
	next := map[[32]byte]uint8{{3}: 1}
	kept = keepLiveSet(kept, next, nil)
	if len(kept) != 1 {
		t.Fatalf("a good read must replace the set, has %d", len(kept))
	}
}

// RR9: with the dashboard fallback off, a live provider that never published a
// signed record is scored as a failed challenge, not left as "could not attempt"
// (which would be retried every tick with no backoff). The dashboard is not asked.
func TestLiveProviderWithNoRecordIsScoredFailed(t *testing.T) {
	signer := rrKey(22)
	account := accountOf(signer)
	var mailboxGets, dashboardHits atomic.Int32
	box := fakeMailbox(t, accountOf(rrKey(23)), nil, &mailboxGets)
	dash := dashboardFor(t, account, "198.51.100.3:7443", &dashboardHits)
	client := clientFor(t, dash.URL, readerAt(t, rrNow, box.URL))
	client.config.NoDashboardFallback = true

	result, err := client.ChallengeAccount(context.Background(), account, true, blockchainbridge.DimensionCompute)
	if err != nil {
		t.Fatalf("a live provider with no record must be a judged failure, not an error: %v", err)
	}
	if result.Unscored || result.ScoreBps != failingScoreBps || result.SampleCount != 1 {
		t.Fatalf("result = %+v, want a failed, scored challenge", result)
	}
	if dashboardHits.Load() != 0 {
		t.Fatalf("the dashboard must not be asked with the fallback off, asked %d times", dashboardHits.Load())
	}

	// A provider the chain does not list is still not attempted at all.
	if _, err := client.ChallengeAccount(context.Background(), account, false, blockchainbridge.DimensionCompute); err == nil {
		t.Fatal("a provider that is neither Verified nor Active must not be attempted")
	}
}
