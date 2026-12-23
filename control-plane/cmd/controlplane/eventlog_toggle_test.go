package main

import "testing"

// #33 rollback: the EVENT_LOG_ENABLED toggle decides whether the workload
// dual-write runs at all. These cases pin how the env value maps to that
// decision, including the fail-safe default for an unparseable value.
func TestEventLogToggleDefaultsOnWhenUnset(t *testing.T) {
	enabled, err := parseEventLogEnabled("")
	if err != nil || !enabled {
		t.Fatalf("unset: enabled=%v err=%v, want enabled and no error", enabled, err)
	}
}

func TestEventLogToggleOffTurnsTheDualWriteOff(t *testing.T) {
	for _, raw := range []string{"0", "f", "F", "false", "FALSE", "False"} {
		enabled, err := parseEventLogEnabled(raw)
		if err != nil {
			t.Fatalf("%q: unexpected error %v", raw, err)
		}
		if enabled {
			t.Fatalf("%q: enabled=true, want the dual-write off", raw)
		}
	}
}

func TestEventLogToggleOnForTrueSpellings(t *testing.T) {
	for _, raw := range []string{"1", "t", "T", "true", "TRUE", "True"} {
		enabled, err := parseEventLogEnabled(raw)
		if err != nil || !enabled {
			t.Fatalf("%q: enabled=%v err=%v, want enabled and no error", raw, enabled, err)
		}
	}
}

// An unparseable value must not switch the audit log off: it stays on and
// reports the error so the caller can log it.
func TestEventLogToggleUnparseableKeepsTheDualWriteOn(t *testing.T) {
	for _, raw := range []string{"no", "off", "yes", " false"} {
		enabled, err := parseEventLogEnabled(raw)
		if err == nil {
			t.Fatalf("%q: want a parse error", raw)
		}
		if !enabled {
			t.Fatalf("%q: enabled=false on a parse error, want the fail-safe on", raw)
		}
	}
}
