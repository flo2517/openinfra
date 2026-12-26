package main

import "testing"

func TestTheGatewaysWordsArePrintedAsOneShortPrintableLine(t *testing.T) {
	if got := gatewayWords([]byte("waiting: a\x1b[2Jb\nc\n")); got != "waiting: a [2Jb c" {
		t.Fatalf("got %q", got)
	}
	if got := gatewayWords(make([]byte, 4096)); len(got) > 200 {
		t.Fatalf("got %d bytes, want at most 200", len(got))
	}
}
