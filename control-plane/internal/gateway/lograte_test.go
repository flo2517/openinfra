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
