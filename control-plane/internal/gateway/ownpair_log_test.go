package gateway

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// A refusal line is counted by its lease and its reason: two reasons on one lease both get a line
// in the same minute, and the same reason on the same lease gets one.
func TestARefusalLineIsCountedByLeaseAndReason(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	in := &OwnIntake{}
	in.logRefusal("own-domain pair", 7, "the first reason")
	in.logRefusal("own-domain pair", 7, "the second reason")
	in.logRefusal("own-domain pair", 7, "the first reason")
	if n := strings.Count(buf.String(), "lease 7"); n != 2 {
		t.Fatalf("%d lines for lease 7, want one per reason (2): %q", n, buf.String())
	}
}
