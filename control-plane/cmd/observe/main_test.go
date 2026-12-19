package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/portalindex"
)

type signer struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signer{public, private}
}

func (s signer) PublicKey() [32]byte {
	var key [32]byte
	copy(key[:], s.public)
	return key
}

func (s signer) Sign(payload []byte) [64]byte {
	var sig [64]byte
	copy(sig[:], ed25519.Sign(s.private, payload))
	return sig
}

// writeLog exports a two-event workload log to a temp file, as a holder of
// the log would, and returns its path.
func writeLog(t *testing.T, s signer) string {
	t.Helper()
	first := eventlog.Sign(s, eventlog.SubjectWorkloadLifecycle, []byte("workload-9"), 1, eventlog.ZeroHash, "SCHEDULING", nil, nil)
	second := eventlog.Sign(s, eventlog.SubjectWorkloadLifecycle, []byte("workload-9"), 2, first.EventID, "RUNNING", []byte("container-1"), nil)
	data, err := portalindex.EncodeLog([]eventlog.Entry{first, second})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "workload.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestObserveReconstructsStateWithOnlyTheLogAndTrustedKey(t *testing.T) {
	s := newSigner(t)
	path := writeLog(t, s)
	trust := hex.EncodeToString(s.public)

	var out bytes.Buffer
	if err := run([]string{"-log", path, "-trust", trust}, &out); err != nil {
		t.Fatalf("run: %v", err)
	}
	var view struct {
		WorkloadID  string `json:"workload_id"`
		State       string `json:"state"`
		ContainerID string `json:"container_id"`
	}
	if err := json.Unmarshal(out.Bytes(), &view); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if view.WorkloadID != "workload-9" || view.State != "RUNNING" || view.ContainerID != "container-1" {
		t.Fatalf("view = %+v", view)
	}
}

func TestObserveRefusesAnUntrustedSignerWithoutOutput(t *testing.T) {
	path := writeLog(t, newSigner(t))
	other := newSigner(t)

	var out bytes.Buffer
	err := run([]string{"-log", path, "-trust", hex.EncodeToString(other.public)}, &out)
	if err == nil {
		t.Fatal("untrusted log was accepted")
	}
	if out.Len() != 0 {
		t.Fatalf("printed a view for a rejected log: %s", out.String())
	}
}

func TestObserveRequiresExplicitTrust(t *testing.T) {
	path := writeLog(t, newSigner(t))
	var out bytes.Buffer
	err := run([]string{"-log", path}, &out)
	if err == nil || !strings.Contains(err.Error(), "-trust") {
		t.Fatalf("err = %v, want a -trust requirement", err)
	}
}

func TestObserveRequiresALogFile(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-trust", "00"}, &out); err == nil {
		t.Fatal("missing -log accepted")
	}
}
