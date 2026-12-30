package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queuereplica"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeReplicasFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "replicas.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReplicasFileNeedsFiveEntries(t *testing.T) {
	p := writeReplicasFile(t, `{"replicas":[{"provider":"00","url":"127.0.0.1:1","certificate":{}}]}`)
	_, err := loadReplicasFile(p)
	if err == nil || !strings.Contains(err.Error(), "has 1 entries, the profile needs 5") {
		t.Fatalf("want a count error, got %v", err)
	}
}

func TestReplicasFileNamesTheBadEntry(t *testing.T) {
	entries := make([]string, 5)
	for i := range entries {
		entries[i] = `{"provider":"zz","url":"127.0.0.1:1","certificate":{}}`
	}
	p := writeReplicasFile(t, `{"replicas":[`+strings.Join(entries, ",")+`]}`)
	_, err := loadReplicasFile(p)
	if err == nil || !strings.Contains(err.Error(), "replica 0 provider") {
		t.Fatalf("want the first bad entry named, got %v", err)
	}
}

func TestReplicaURLMustBeHostPort(t *testing.T) {
	if err := checkReplicaURL("no-port"); err == nil {
		t.Fatal("a url without a port must be refused")
	}
	if err := checkReplicaURL("10.0.0.5:9443"); err != nil {
		t.Fatalf("host:port refused: %v", err)
	}
}

// QG64: each replica line carries its own lease; a line without one is refused, and named.
func TestReplicaLineNeedsItsLease(t *testing.T) {
	entries := make([]string, 5)
	for i := range entries {
		entries[i] = `{"provider":"` + strings.Repeat("0", 63) + string(rune('1'+i)) + `","url":"127.0.0.1:1","certificate":{}}`
	}
	p := writeReplicasFile(t, `{"replicas":[`+strings.Join(entries, ",")+`]}`)
	_, err := loadReplicasFile(p)
	if err == nil || !strings.Contains(err.Error(), "replica 0") || !strings.Contains(err.Error(), "lease_id") {
		t.Fatalf("want the first line without a lease named, got %v", err)
	}
}

// fakeGenesisRPC answers chain_getBlockHash with a fixed hash.
type fakeGenesisRPC struct{ hash string }

func (f fakeGenesisRPC) Call(method string, _ ...any) (json.RawMessage, error) {
	if method != "chain_getBlockHash" {
		return nil, errors.New("unexpected method " + method)
	}
	return json.Marshal(f.hash)
}

// QG69: the chain the endpoint serves must have the genesis the command was given.
func TestRPCGenesisMustMatchTheFlag(t *testing.T) {
	var want [32]byte
	for i := range want {
		want[i] = 0xaa
	}
	if err := checkRPCGenesis(fakeGenesisRPC{hash: "0x" + strings.Repeat("aa", 32)}, want); err != nil {
		t.Fatalf("the matching genesis was refused: %v", err)
	}
	if err := checkRPCGenesis(fakeGenesisRPC{hash: "0x" + strings.Repeat("bb", 32)}, want); err == nil {
		t.Fatal("a different chain must be refused")
	}
}

// QG68: a first entry that was recorded as pending but never sent has no pin file, and that is not
// a refusal. The state is read back from a file, as the command reads it.
func TestPendingFirstEntryWithoutPinFileIsNotRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.queue-00.state")
	pending := producerState{Pending: &pendingSend{Sequence: 1, EntryHash: strings.Repeat("ab", 32)}}
	if err := saveProducerState(path, pending); err != nil {
		t.Fatal(err)
	}
	st, err := loadProducerState(path)
	if err != nil {
		t.Fatal(err)
	}
	hasEntries, allowNew := quorumPinState(st, 1, false)
	if hasEntries {
		t.Fatal("a pending first entry must not require a pin file: it was never sent")
	}
	if !allowNew {
		t.Fatal("the first version may be pinned by the first send")
	}
	// A queue with a confirmed entry does require its pin file.
	sent := producerState{Sequence: 3, PrevEntryHash: strings.Repeat("cd", 32)}
	if err := saveProducerState(path, sent); err != nil {
		t.Fatal(err)
	}
	st, err = loadProducerState(path)
	if err != nil {
		t.Fatal(err)
	}
	if hasEntries, _ := quorumPinState(st, 1, false); !hasEntries {
		t.Fatal("a queue with confirmed entries must require its pin file")
	}
}

// writeSignedReplicas writes a five-line replica list whose certificates are signed by each
// provider's own key, as agent-cli replica-certificate does. The line at badAt, when >= 0, gets a
// zero signature (QG76).
func writeSignedReplicas(t *testing.T, genesis [32]byte, badAt int) string {
	t.Helper()
	type line struct {
		Provider    string         `json:"provider"`
		URL         string         `json:"url"`
		LeaseID     uint64         `json:"lease_id"`
		Certificate map[string]any `json:"certificate"`
	}
	var lines []line
	for i := 0; i < 5; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var provider [32]byte
		copy(provider[:], pub)
		c := queuereplica.Certificate{Genesis: genesis, Provider: provider, NodeKey: provider,
			Purpose: queuereplica.Purpose, IssuedAt: uint64(time.Now().Add(-time.Minute).Unix()),
			NotAfter: uint64(time.Now().Add(time.Hour).Unix())}
		copy(c.Signature[:], ed25519.Sign(priv, queuereplica.Message(c)))
		if i == badAt {
			c.Signature = [64]byte{}
		}
		lines = append(lines, line{Provider: hex.EncodeToString(provider[:]), URL: "127.0.0.1:9000", LeaseID: uint64(i + 1),
			Certificate: map[string]any{
				"genesis": hex.EncodeToString(genesis[:]), "provider": hex.EncodeToString(provider[:]),
				"node_key": hex.EncodeToString(provider[:]), "purpose": queuereplica.Purpose,
				"issued_at": c.IssuedAt, "not_after": c.NotAfter, "signature": hex.EncodeToString(c.Signature[:]),
			}})
	}
	raw, err := json.Marshal(map[string]any{"replicas": lines})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "replicas.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// QG76: check-replicas checks the signature, the genesis and the dates, and names the bad line.
func TestCheckReplicasChecksTheSignature(t *testing.T) {
	genesis := [32]byte{0x42}
	gh := hex.EncodeToString(genesis[:])
	good := writeSignedReplicas(t, genesis, -1)
	var out bytes.Buffer
	if err := runQueueCheckReplicas([]string{"--replicas-file", good, "--genesis-hex", gh}, &out); err != nil {
		t.Fatalf("a signed list was refused: %v", err)
	}
	if !strings.Contains(out.String(), "replicas: 5 ok") {
		t.Fatalf("summary missing: %s", out.String())
	}
	bad := writeSignedReplicas(t, genesis, 2)
	err := runQueueCheckReplicas([]string{"--replicas-file", bad, "--genesis-hex", gh}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "replica 2") {
		t.Fatalf("a zero signature must be refused and named, got %v", err)
	}
	other := hex.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	if err := runQueueCheckReplicas([]string{"--replicas-file", good, "--genesis-hex", other}, &bytes.Buffer{}); err == nil {
		t.Fatal("a certificate for another genesis must be refused")
	}
}

// A producer that sent under version 1 has entries, but none at version 2 until it sends there. The first send at version 2
// needs the explicit --first-send (its pins are taken then), and a pin file is required only once version 2 holds entries.
func TestAPinFileIsNeededOnlyAtTheVersionWithEntries(t *testing.T) {
	onOne := producerState{Sequence: 3, PrevEntryHash: strings.Repeat("cd", 32)}
	if hasEntries, allowNew := quorumPinState(onOne, 2, false); hasEntries || allowNew {
		t.Fatalf("version 2 has no entries and needs --first-send: hasEntries=%v allowNew=%v", hasEntries, allowNew)
	}
	if hasEntries, allowNew := quorumPinState(onOne, 2, true); hasEntries || !allowNew {
		t.Fatalf("with --first-send version 2 may take its first pin: hasEntries=%v allowNew=%v", hasEntries, allowNew)
	}
	if hasEntries, _ := quorumPinState(onOne, 1, false); !hasEntries {
		t.Fatal("version 1 holds the entries sent before: its pin file is required")
	}
	onTwo := onOne
	onTwo.Version = 2
	if hasEntries, _ := quorumPinState(onTwo, 2, false); !hasEntries {
		t.Fatal("once version 2 holds entries its pin file is required, so a lost pin still refuses")
	}
	legacy := producerState{Sequence: 3}
	if hasEntries, _ := quorumPinState(legacy, 1, false); !hasEntries {
		t.Fatal("a state from before the version field is version 1")
	}
}

// After a change of the queue's list the wallet has pins for the old version only. The refusal says what to do, and
// --first-send is enough. When the old pins are lost too, --first-send is not: the pin file is what is missing.
func TestAfterAListChangeOnlyALostPinFileIsRefusedWithFirstSend(t *testing.T) {
	genesis, queue, provider, key := [32]byte{7}, []byte("q"), [32]byte{1}, [32]byte{2}
	pinnedAt := func(version uint32) string {
		dir := t.TempDir()
		pins, err := queuequorum.OpenPins(dir, genesis, queue, version, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := pins.Pin(version, provider, key); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for name, c := range map[string]struct {
		dir       string
		state     producerState
		version   uint32
		firstSend bool
		want      string // empty: the send goes on
	}{
		"list changed":                               {pinnedAt(1), producerState{Sequence: 3, Version: 1}, 2, false, "with --first-send"},
		"list changed, first send":                   {pinnedAt(1), producerState{Sequence: 3, Version: 1}, 2, true, ""},
		"list changed, old state":                    {pinnedAt(1), producerState{Sequence: 3}, 2, true, ""},
		"list changed, pins lost":                    {t.TempDir(), producerState{Sequence: 3, Version: 1}, 2, true, "restore the file"},
		"list changed, pins of an older version":     {pinnedAt(1), producerState{Sequence: 3, Version: 2}, 3, true, "restore the file"},
		"same version, pins lost":                    {t.TempDir(), producerState{Sequence: 3, Version: 2}, 2, true, "restore it from backup"},
		"old state sent at version 2, pins lost":     {t.TempDir(), producerState{Sequence: 3}, 2, true, "restore the file"},
		"old state sent at version 2, pins there":    {pinnedAt(2), producerState{Sequence: 3}, 2, false, ""},
		"the chain endpoint is behind":               {pinnedAt(3), producerState{Sequence: 3, Version: 3}, 2, true, "up to date"},
		"first entry, nothing sent":                  {t.TempDir(), producerState{}, 2, false, ""},
		"first send at the new version was cut":      {pinnedAt(2), producerState{Sequence: 3, Version: 1}, 2, false, ""},
		"same version, first send passed every time": {pinnedAt(2), producerState{Sequence: 3, Version: 2}, 2, true, ""},
	} {
		_, err := openSendPins(c.dir, genesis, queue, c.version, c.state, c.firstSend)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

// The sequence and the version are one write: when it fails the entry stays pending, so a rerun sends the same entry.
func TestAnAcceptedEntryAndItsVersionAreSavedTogether(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.state")
	ck, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	queue := []byte("q")
	send := func(payload string) error {
		_, _, err := sendEntryAt(context.Background(), 2, path, ck, queue, nil, 500, sealerFor(t, queue, payload),
			func(context.Context, *queuev1.AppendRequest) (string, error) { return "stored", nil })
		return err
	}
	saves := 0
	stateSaveHook = func() error {
		if saves++; saves == 2 {
			return errors.New("disk full")
		}
		return nil
	}
	defer func() { stateSaveHook = nil }()
	if err := send("a"); err == nil {
		t.Fatal("a failed save must be reported")
	}
	st, err := loadProducerState(path)
	if err != nil || st.Pending == nil || st.Sequence != 0 || st.Version != 0 {
		t.Fatalf("the entry must stay pending: %+v, %v", st, err)
	}
	if err := send("a"); err != nil {
		t.Fatal(err)
	}
	if st, err = loadProducerState(path); err != nil || st.Pending != nil || st.Sequence != 1 || st.Version != 2 || saves != 3 {
		t.Fatalf("sequence and version must be saved in one write: %+v, %v, %d writes", st, err, saves)
	}
}
