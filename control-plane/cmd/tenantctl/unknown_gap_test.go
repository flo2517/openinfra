package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/observationbatch"
)

// An unknown-count gap is shown by the times of the records around it, never by a number (SG52).
func TestUnknownGapIsShownByItsTimesOnly(t *testing.T) {
	timeline := []timedRecord{
		{Sequence: 3, AtMs: 1_798_120_800_000},
		{Sequence: 9, AtMs: 1_798_120_860_000},
	}
	gap := observationbatch.Gap{FirstSequence: 4, LastSequence: 4, DroppedRecords: observationbatch.UnknownDropped}
	got := unknownGapWording(timeline, gap)
	want := "an unknown number of lines may be missing between 2026-12-24T14:00:00Z and 2026-12-24T14:01:00Z"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := unknownGapWording(nil, gap); !strings.Contains(got, "no verified record") {
		t.Fatalf("no records: got %q", got)
	}
}
