package main

import "testing"

func TestLogsIsRefusedByDefaultAndBeforeAnyPayment(t *testing.T) {
	if err := logsRefusal(true, ""); err == nil {
		t.Fatal("--logs is refused while the switch is unset")
	}
	if err := logsRefusal(true, "false"); err == nil {
		t.Fatal("--logs is refused while the switch is false")
	}
	if err := logsRefusal(true, "true"); err != nil {
		t.Fatalf("--logs is allowed with the switch on: %v", err)
	}
	if err := logsRefusal(false, ""); err != nil {
		t.Fatalf("a submit without --logs is not affected: %v", err)
	}
}
