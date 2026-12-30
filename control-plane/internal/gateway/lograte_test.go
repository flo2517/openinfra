package gateway

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

// Each reason writes one line per window; the rest are counted and reported when the next window starts.
func TestARefusalReasonWritesOneLinePerWindow(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	clock := time.Unix(1_700_000_000, 0)
	r := newRefusalLog(func() time.Time { return clock })
	for i := 0; i < 100; i++ {
		r.Logf("no-replica", "gateway: connection closed, no routable replica: %d", i)
	}
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Fatalf("100 refusals in one window wrote %d lines, want 1", got)
	}
	r.flush()
	clock = clock.Add(refusalWindow)
	r.Logf("no-replica", "gateway: connection closed, no routable replica: next")
	out := buf.String()
	if !strings.Contains(out, "99 more no-replica refusals") {
		t.Fatalf("the window's count is not reported:\n%s", out)
	}
	if strings.Count(out, "no routable replica") != 2 {
		t.Fatalf("want one line per window, got:\n%s", out)
	}
}

// Two reasons do not share a window: each writes its own first line.
func TestReasonsAreCountedSeparately(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	clock := time.Unix(1_700_000_000, 0)
	r := newRefusalLog(func() time.Time { return clock })
	r.Logf("a", "first a")
	r.Logf("b", "first b")
	r.Logf("a", "second a")
	if !strings.Contains(buf.String(), "first a") || !strings.Contains(buf.String(), "first b") || strings.Contains(buf.String(), "second a") {
		t.Fatalf("unexpected lines:\n%s", buf.String())
	}
}

// The intake's refusal goes through the same limit: a second refusal of one reason in the window
// is counted, not written, and the window's count names the reason.
func TestAnIntakeRefusalIsLimitedByReason(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	clock := time.Unix(1_700_000_000, 0)
	r := newRefusalLog(func() time.Time { return clock })
	for lease := 1; lease <= 50; lease++ {
		r.Logf("the key is not the lease's consumer", "gateway: intake refused a declaration for lease %d: %s", lease, "the key is not the lease's consumer")
	}
	if n := strings.Count(buf.String(), "intake refused a declaration"); n != 1 {
		t.Fatalf("50 refusals of one reason in a window wrote %d lines, want 1", n)
	}
	r.flush()
	clock = clock.Add(refusalWindow)
	r.Logf("the key is not the lease's consumer", "gateway: intake refused a declaration for lease %d: %s", 51, "x")
	if !strings.Contains(buf.String(), "49 more the key is not the lease's consumer refusals") {
		t.Fatalf("the window's count is missing:\n%s", buf.String())
	}
}

// A count is written when its window ends, even if no later refusal comes.
func TestTheCountIsWrittenWhenTheWindowEnds(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	clock := time.Unix(1_700_000_000, 0)
	r := newRefusalLog(func() time.Time { return clock })
	r.Logf("the key is not the lease's consumer", "line for lease %d", 1)
	r.Logf("the key is not the lease's consumer", "line for lease %d", 2)
	if strings.Contains(buf.String(), "more") {
		t.Fatal("the count was written before the window ended")
	}
	r.flush()
	if !strings.Contains(buf.String(), "1 more the key is not the lease's consumer refusals") {
		t.Fatalf("the count was not written at the end of the window:\n%s", buf.String())
	}
}

// A failed opening to the Agent is limited like the other per-connection refusals.
func TestAFailedOpeningIsLimitedToOneLinePerMinute(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	clock := time.Unix(1_700_000_000, 0)
	r := newRefusalLog(func() time.Time { return clock })
	for i := 0; i < 20; i++ {
		r.Logf("opening-failed", "gateway: lease %d: the opening to the Agent failed: %v", 7, "closed")
	}
	if n := strings.Count(buf.String(), "the opening to the Agent failed"); n != 1 {
		t.Fatalf("20 failed openings in one minute wrote %d lines, want 1", n)
	}
}
