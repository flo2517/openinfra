package main

import (
	"testing"
)

// QG102: a second holder of a state directory's lock is refused, so a repair cannot run beside a node.
func TestStateDirLockRefusesASecondHolder(t *testing.T) {
	dir := t.TempDir()
	first, err := lockStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockStateDir(dir); err == nil {
		second.Close()
		t.Fatal("a second holder of the state directory was accepted")
	}
	first.Close()
	again, err := lockStateDir(dir)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again.Close()
}
