package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadLogsRefusesAFileThatNamesNoLease(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("4294967296.json")
	logs, err := readLogs(dir)
	if err != nil || len(logs) != 1 || logs[0].LeaseID != 4294967296 {
		t.Fatalf("logs %+v, err %v", logs, err)
	}
	for _, name := range []string{"workload.json", "7.txt", "007.json"} {
		write(name)
		if _, err := readLogs(dir); err == nil {
			t.Fatalf("%s was accepted or left out in silence", name)
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRebuildRequiresTheOperatorsInputs(t *testing.T) {
	t.Setenv("PORTAL_DATABASE_URL", "")
	genesis := strings.Repeat("11", 32)
	for _, args := range [][]string{
		nil, {"serve"}, {"show", "extra"}, {"rebuild"},
		{"rebuild", "-rpc", "http://127.0.0.1:1", "-genesis", "11", "-bridge", "none", "-logs", t.TempDir()},
		{"rebuild", "-rpc", "http://127.0.0.1:1", "-genesis", genesis, "-bridge", "x", "-logs", t.TempDir()},
		{"rebuild", "-rpc", "http://127.0.0.1:1", "-genesis", genesis, "-bridge", "none", "-logs", t.TempDir()},
		{"show"},
	} {
		if err := run(args, io.Discard); err == nil {
			t.Fatalf("%v was accepted", args)
		}
	}
}
