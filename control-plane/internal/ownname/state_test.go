package ownname

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// DN22: a restart keeps the grace clock. The name closes after an hour of agreed absence
// that began before the restart, not an hour after it.
func TestRestartKeepsTheGraceClock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t0 := time.Unix(1_000_000, 0)
	st := NameState{Routed: "h1", LastAgreed: t0}
	absent := []Decl{{ID: "h1", Outcome: AgreedAbsent}}
	st = DecideName(st, t0.Add(10*time.Minute), absent)
	if st.AbsentSince.IsZero() {
		t.Fatal("the absence clock did not start")
	}
	if err := SaveStates(path, map[string]NameState{"shop.example.com": st}); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadStates(path)
	if err != nil {
		t.Fatal(err)
	}
	after := loaded["shop.example.com"]
	if !after.AbsentSince.Equal(st.AbsentSince) {
		t.Fatalf("a restart moved the absence clock: %v != %v", after.AbsentSince, st.AbsentSince)
	}
	// Still routed 50 minutes after the first absence, and closed past the hour.
	if got := DecideName(after, t0.Add(60*time.Minute), absent); got.Routed != "h1" {
		t.Fatalf("closed before the hour: %+v", got)
	}
	if got := DecideName(after, t0.Add(10*time.Minute+time.Hour+time.Second), absent); got.Routed != "" {
		t.Fatalf("still routed after the hour of agreed absence: %+v", got)
	}
}

func TestMissingStateFileIsEmpty(t *testing.T) {
	st, err := LoadStates(filepath.Join(t.TempDir(), "none.json"))
	if err != nil || len(st) != 0 {
		t.Fatalf("missing file: %v, %v", st, err)
	}
}

func TestBadStateFileIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := SaveStates(path, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeRaw(path, "not json"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStates(path); err == nil {
		t.Fatal("a file that is not the state format was read")
	}
}

func writeRaw(path, s string) error {
	return os.WriteFile(path, []byte(s), 0o600)
}
