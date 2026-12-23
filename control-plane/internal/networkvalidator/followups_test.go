package networkvalidator

import (
	"context"
	"encoding/hex"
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

// A provider that rotated publishes its record under the new key: the window
// starts again.
func TestAKeyChangeRestartsTheRecentlyLiveWindow(t *testing.T) {
	ls := newLiveState()
	now := time.Unix(int64(rrNow), 0)
	p := [32]byte{5}
	ls.update(map[[32]byte]uint8{p: 2}, nil, now)
	ls.noteKeys(map[[32]byte]blockchainbridge.LiveProvider{p: {Key: p}}, now)
	later := now.Add(time.Hour)
	ls.noteKeys(map[[32]byte]blockchainbridge.LiveProvider{p: {Key: p}}, later)
	if ls.recentlyLive(p, later) {
		t.Fatal("the same key must not restart the window")
	}
	ls.noteKeys(map[[32]byte]blockchainbridge.LiveProvider{p: {Key: [32]byte{6}}}, later)
	if !ls.recentlyLive(p, later.Add(9*time.Minute)) {
		t.Fatal("a new key must restart the window")
	}
	// A provider that keeps changing its key cannot keep the window open.
	ls.noteKeys(map[[32]byte]blockchainbridge.LiveProvider{p: {Key: [32]byte{7}}}, later.Add(30*time.Minute))
	if ls.recentlyLive(p, later.Add(31*time.Minute)) {
		t.Fatal("a second change within the hour must not restart the window")
	}
	ls.noteKeys(map[[32]byte]blockchainbridge.LiveProvider{p: {Key: [32]byte{8}}}, later.Add(2*time.Hour))
	if !ls.recentlyLive(p, later.Add(2*time.Hour)) {
		t.Fatal("a change after the hour restarts it")
	}
}

// RR9b: the scoring rule for a live provider with no record. Only an established
// provider whose counted mailboxes answered 404 is scored failed; a provider that
// just became live, a provider not live, and any other error are not.
func TestOnlyAnEstablishedProviderWithNoRecordIsScoredFailed(t *testing.T) {
	if !scoredFailed(errNoSignedRecord, true, false) {
		t.Fatal("a live, established provider with no record must be scored failed")
	}
	if scoredFailed(errNoSignedRecord, true, true) {
		t.Fatal("a provider that only just became live must not be scored failed")
	}
	if scoredFailed(errNoSignedRecord, false, false) {
		t.Fatal("a provider that is not live must not be scored failed")
	}
	if scoredFailed(errTestRead, true, false) {
		t.Fatal("any other error must not be scored failed")
	}
}

// RR9c: a record the provider signed, with an address the endpoint rule refuses,
// is the provider's answer: it is scored failed at once (no grace), it is not dialed
// or resolved through the dashboard, and it is not kept.
func TestAProviderSignedRefusedEndpointIsAFailedChallenge(t *testing.T) {
	signer := rrKey(25)
	account := accountOf(signer)
	var mailboxGets, dashboardHits atomic.Int32
	box := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-10, "10.0.0.5:7443"), &mailboxGets)
	dash := dashboardFor(t, account, "198.51.100.5:7443", &dashboardHits)
	reader := readerAt(t, rrNow, box.URL)
	client := clientFor(t, dash.URL, reader)

	_, err := client.ChallengeAccount(context.Background(), account, true, blockchainbridge.DimensionCompute)
	if !errors.Is(err, errBadSignedEndpoint) {
		t.Fatalf("err = %v, want errBadSignedEndpoint", err)
	}
	if !scoredFailed(err, true, false) {
		t.Fatal("the provider's own refused record must be scored failed at once")
	}
	if dashboardHits.Load() != 0 {
		t.Fatalf("the dashboard must not be asked for a provider that published a record, asked %d times", dashboardHits.Load())
	}
	if _, src := reader.Endpoint(context.Background(), account, true); src != SourceRefused {
		t.Fatalf("the refused record must not be kept: source=%v, want SourceRefused", src)
	}
}

// RR9d: one dead mailbox does not veto a "no record" verdict for ever. Within the
// silence window it counts and blocks; after MailboxSilentAfter it is left out, and
// the other mailbox's 404 is enough.
func TestADeadMailboxIsLeftOutAfterTenMinutes(t *testing.T) {
	signer := rrKey(26)
	account := accountOf(signer)
	var gets atomic.Int32
	live := fakeMailbox(t, accountOf(rrKey(27)), nil, &gets)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()
	reader := readerAt(t, rrNow, live.URL, downURL)
	clock := time.Unix(int64(rrNow), 0)
	reader.now = func() time.Time { return clock }

	if _, src := reader.Endpoint(context.Background(), account, true); src != SourceUnanswered {
		t.Fatalf("with the dead mailbox counted, nothing settles: source=%v, want SourceUnanswered", src)
	}
	clock = clock.Add(MailboxSilentAfter + time.Minute)
	// RR9d/RR9e: leaving the dead mailbox out leaves one counted of two configured,
	// which is below the two needed, so there is still no verdict.
	if _, src := reader.Endpoint(context.Background(), account, true); src != SourceUnanswered {
		t.Fatalf("after ten minutes one counted of two configured is below two: source=%v, want SourceUnanswered", src)
	}
}

// RR9d: with one mailbox configured, its 404 decides alone (a test setting).
func TestOneConfiguredMailboxDecidesAlone(t *testing.T) {
	signer := rrKey(31)
	account := accountOf(signer)
	var gets atomic.Int32
	only := fakeMailbox(t, accountOf(rrKey(32)), nil, &gets)
	reader := readerAt(t, rrNow, only.URL)
	if _, src := reader.Endpoint(context.Background(), account, true); src != SourceNone {
		t.Fatalf("the one configured mailbox answered 404: source=%v, want SourceNone", src)
	}
}

// RR9e: a mailbox that only ever served records is not silent when a later read has
// one failure. Mailbox B serves P1's record at t0 and t0+9 min, fails P2 at t0+11 min,
// A answers 404: B's failure must block the verdict (SourceUnanswered), not be left out.
func TestAMailboxThatOnlyServedRecordsIsNotLeftOutAtItsFirstFailure(t *testing.T) {
	p1 := rrKey(33)
	p2 := rrKey(34)
	acc1 := accountOf(p1)
	acc2 := accountOf(p2)
	wire := rrRecord(p1, rrGenesis, rrNow-10, "198.51.100.7:7443")
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/endpoint-records/"+hex.EncodeToString(acc1[:]) {
			_, _ = w.Write(wire)
			return
		}
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	t.Cleanup(b.Close)
	var aGets atomic.Int32
	a := fakeMailbox(t, accountOf(rrKey(35)), nil, &aGets)
	reader := readerAt(t, rrNow, a.URL, b.URL)
	clock := time.Unix(int64(rrNow), 0)
	reader.now = func() time.Time { return clock }

	if _, src := reader.Endpoint(context.Background(), acc1, true); src != SourceRecord {
		t.Fatalf("P1 at t0: source=%v, want SourceRecord", src)
	}
	clock = clock.Add(9 * time.Minute)
	if _, src := reader.Endpoint(context.Background(), acc1, true); src != SourceRecord {
		t.Fatalf("P1 at t0+9: source=%v, want SourceRecord", src)
	}
	clock = clock.Add(2 * time.Minute)
	if _, src := reader.Endpoint(context.Background(), acc2, true); src != SourceUnanswered {
		t.Fatalf("P2 at t0+11 with B failing: source=%v, want SourceUnanswered (B is not silent)", src)
	}
}

// RR9d: with two counted mailboxes, "no record" needs both to answer 404 in the read.
func TestNoRecordNeedsTheCountedMailboxesToAnswer(t *testing.T) {
	signer := rrKey(28)
	account := accountOf(signer)
	var gets atomic.Int32
	a := fakeMailbox(t, accountOf(rrKey(29)), nil, &gets)
	b := fakeMailbox(t, accountOf(rrKey(30)), nil, &gets)
	reader := readerAt(t, rrNow, a.URL, b.URL)
	if _, src := reader.Endpoint(context.Background(), account, true); src != SourceNone {
		t.Fatalf("two counted mailboxes that both answer 404 give no record: source=%v", src)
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

// RR10: a mailbox URL with userinfo is refused, and its log form never shows it.
func TestAMailboxURLWithUserinfoIsRefused(t *testing.T) {
	if _, err := ParseMailbox("http://user:secret@127.0.0.1:28090/", true); err == nil {
		t.Fatal("a mailbox URL with userinfo must be refused")
	}
	m, err := ParseMailbox("http://127.0.0.1:28090/prefix", true)
	if err != nil {
		t.Fatal(err)
	}
	if m.String() != "http://127.0.0.1:28090/prefix" {
		t.Fatalf("String() = %q", m.String())
	}
}

// RR10b: with one configured mailbox and no switch, its 404 gives no verdict.
func TestOneMailboxWithoutTheSwitchGivesNoVerdict(t *testing.T) {
	account := accountOf(rrKey(36))
	var gets atomic.Int32
	only := fakeMailbox(t, accountOf(rrKey(37)), nil, &gets)
	reader := readerAt(t, rrNow, only.URL)
	reader.singleMailboxVerdicts = false
	if _, src := reader.Endpoint(context.Background(), account, true); src != SourceUnanswered {
		t.Fatalf("one mailbox without the switch: source=%v, want SourceUnanswered", src)
	}
}
