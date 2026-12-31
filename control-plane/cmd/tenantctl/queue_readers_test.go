package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

// readersBundle is a bundle for one queue with the given readers. Signing is
// not needed here: the planning reads the policy only. The producer key must be a
// real composite key, because the policy hash checks it.
func readersBundle(t *testing.T, readers ...[32]byte) *queueregistry.Bundle {
	t.Helper()
	owner := [32]byte{1}
	pol := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3,
		MaxBytes: 2 << 20, Owner: owner, Producers: [][]byte{quorumProducer(t).PublicKey()}, Consumers: readers}
	return &queueregistry.Bundle{QueueID: bytes.Repeat([]byte{5}, 32), Version: 1, Policy: pol, ReplicaSet: [32]byte{7}}
}

func reader(b byte) [32]byte { return [32]byte{b, b, b} }

// Adding a reader keeps the readers already there, and the writers, the owner
// and the replica set.
func TestAddingAReaderKeepsTheOtherReadersAndTheWriters(t *testing.T) {
	b := readersBundle(t, reader(2), reader(3))
	plan, err := planReaders(b, [][32]byte{reader(4)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := [][32]byte{reader(2), reader(3), reader(4)}; !equalReaders(plan.policy.Consumers, want) {
		t.Fatalf("readers after the add = %v, want %v", plan.policy.Consumers, want)
	}
	if !bytes.Equal(plan.policy.Producers[0], b.Policy.Producers[0]) || plan.policy.Owner != b.Policy.Owner ||
		plan.policy.WriteQuorum != b.Policy.WriteQuorum || plan.policy.MaxBytes != b.Policy.MaxBytes {
		t.Fatal("the writers, the owner or the limits changed")
	}
	if len(plan.lines) != 1 || plan.lines[0] != "+ reader "+readerHex(reader(4)) {
		t.Fatalf("the preview must show exactly the added reader, got %q", plan.lines)
	}
}

// Removing a reader keeps the rest.
func TestRemovingAReaderKeepsTheRest(t *testing.T) {
	b := readersBundle(t, reader(2), reader(3), reader(4))
	plan, err := planReaders(b, nil, [][32]byte{reader(3)})
	if err != nil {
		t.Fatal(err)
	}
	if want := [][32]byte{reader(2), reader(4)}; !equalReaders(plan.policy.Consumers, want) {
		t.Fatalf("readers after the removal = %v, want %v", plan.policy.Consumers, want)
	}
	if len(plan.lines) != 1 || plan.lines[0] != "- reader "+readerHex(reader(3)) {
		t.Fatalf("the preview must show exactly the removed reader, got %q", plan.lines)
	}
}

// The new commitment differs from the bundle's, so the chain must be updated.
func TestAReaderChangeMovesTheCommitment(t *testing.T) {
	b := readersBundle(t, reader(2))
	plan, err := planReaders(b, [][32]byte{reader(3)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.commitment == bundleCommitment(b) {
		t.Fatal("a reader change must change the commitment")
	}
}

// A queue keeps at least one reader, and a change must change something.
func TestRefusesAnEmptyReaderListAndANoOpChange(t *testing.T) {
	b := readersBundle(t, reader(2))
	if _, err := planReaders(b, nil, [][32]byte{reader(2)}); err == nil {
		t.Fatal("removing the last reader must be refused")
	}
	if _, err := planReaders(b, [][32]byte{reader(2)}, nil); err == nil {
		t.Fatal("adding a reader who is already there must be refused")
	}
	if _, err := planReaders(b, nil, [][32]byte{reader(9)}); err == nil {
		t.Fatal("removing a reader who is not there must be refused")
	}
	if _, err := planReaders(b, [][32]byte{reader(3)}, [][32]byte{reader(3)}); err == nil {
		t.Fatal("the same reader in --add and --remove must be refused")
	}
	if _, err := planReaders(b, [][32]byte{reader(3), reader(3)}, nil); err == nil {
		t.Fatal("the same reader twice in --add must be refused")
	}
}

// A bundle the chain has moved past is refused: the readers would be planned on
// a policy that is no longer the one on chain.
func TestAStaleBundleIsRefused(t *testing.T) {
	b := readersBundle(t, reader(2))
	current := queueregistry.Record{Found: true, Version: b.Version, Commitment: bundleCommitment(b)}
	if err := checkNotStale(b, current); err != nil {
		t.Fatalf("a bundle that matches the chain must pass: %v", err)
	}
	moved := current
	moved.Version++
	if err := checkNotStale(b, moved); err == nil {
		t.Fatal("a bundle behind the chain's version must be refused")
	}
	other := current
	other.Commitment[0] ^= 1
	if err := checkNotStale(b, other); err == nil {
		t.Fatal("a bundle whose commitment differs from the chain's must be refused")
	}
	if err := checkNotStale(b, queueregistry.Record{Found: true, Version: b.Version, Commitment: current.Commitment, Retired: true}); err == nil {
		t.Fatal("a retired queue takes no reader change")
	}
	if err := checkNotStale(b, queueregistry.Record{}); err == nil {
		t.Fatal("a queue the chain does not show must be refused")
	}
}

// update_commitment is pallet 24, call 1, then the queue id hash and the commitment.
func TestUpdateCommitmentCallEncoding(t *testing.T) {
	idHash, commitment := [32]byte{0xA1}, [32]byte{0xB2}
	call := tenantclient.EncodeQueueUpdateCommitmentCall(idHash, commitment)
	want := append([]byte{tenantclient.QueueRegistryPalletIndex, tenantclient.QueueUpdateCommitmentCallIndex}, idHash[:]...)
	want = append(want, commitment[:]...)
	if !bytes.Equal(call, want) {
		t.Fatalf("encoding = %x, want %x", call, want)
	}
}

func equalReaders(a, b [][32]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Before anything is signed, the change says how long a removed reader can still
// read, and that every node must restart with the new bundle.
func TestTheChangeStatesTheDelayBeforeItIsSigned(t *testing.T) {
	lines := readerChangeWarnings()
	text := strings.Join(lines, "\n")
	for _, want := range []string{"100 blocks", "about 5 minutes", "300 blocks", "about 15 minutes", "restart", "--bundle"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the warning must contain %q, got:\n%s", want, text)
		}
	}
}

// readersRun is an owner with a real wallet and a signed bundle at version 1, and a chain whose queue record the
// test sets. The chain counts the calls it is given.
type readersRun struct {
	wallet, bundle, out, url string
	record                   queueregistry.Record
	readErr                  error
	submitted                int
	onSubmit                 func()
	storage                  map[string]string // the chain's storage, by key; empty until an account changes its key
}

func newReadersRun(t *testing.T) *readersRun {
	t.Helper()
	wallet, replicas, policy := setupInputs(t, "", "3")
	r := &readersRun{wallet: wallet, bundle: filepath.Join(t.TempDir(), "v1.json"), out: filepath.Join(t.TempDir(), "v2.json")}
	if err := runQueueSetup(setupArgs(t, wallet, replicas, policy, r.bundle, "1"), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	r.record = queueregistry.Record{Found: true, Version: 1, Commitment: bundleCommitment(r.load(t, r.bundle))}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(req.Body).Decode(&body)
		var result any
		switch body.Method {
		case "state_getRuntimeVersion":
			result = map[string]any{"specVersion": 50, "transactionVersion": 31}
		case "system_accountNextIndex":
			result = 0
		case "state_getStorage":
			var key string
			if len(body.Params) > 0 {
				_ = json.Unmarshal(body.Params[0], &key)
			}
			if value, ok := r.storage[key]; ok {
				result = value
			}
		case "chain_getHeader":
			zero := "0x" + strings.Repeat("07", 32)
			result = map[string]any{"parentHash": zero, "number": "0x64", "stateRoot": zero, "extrinsicsRoot": zero}
		case "author_submitExtrinsic":
			r.submitted++
			if r.onSubmit != nil {
				r.onSubmit()
			}
			result = "0x" + strings.Repeat("11", 32)
		default:
			result = "0x01" + strings.Repeat("00", 31) // the genesis setupArgs' chain gives
		}
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": body.ID, "result": result})
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	r.url = srv.URL
	old := queueFinalRead
	queueFinalRead = func(string, bool, [32]byte, []byte) (queueregistry.Record, error) { return r.record, r.readErr }
	t.Cleanup(func() { queueFinalRead = old })
	return r
}

func (r *readersRun) load(t *testing.T, path string) *queueregistry.Bundle {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := queueregistry.ParseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Verify([32]byte(b.OwnerKey[:32])); err != nil {
		t.Fatal(err)
	}
	return b
}

func (r *readersRun) run(extra ...string) (string, error) {
	var out bytes.Buffer
	err := runQueueReaders(append([]string{"--wallet", r.wallet, "--bundle", r.bundle, "--chain", r.url, "--wait-secs", "0"}, extra...), &out)
	return out.String(), err
}

// final makes the chain hold the change at the given version, as the pallet does.
func (r *readersRun) final(t *testing.T, version uint32, add, remove [][32]byte) {
	t.Helper()
	plan, err := planReaders(r.load(t, r.bundle), add, remove)
	if err != nil {
		t.Fatal(err)
	}
	r.record = queueregistry.Record{Found: true, Version: version, Commitment: plan.commitment}
}

// The preview shows every reader the queue has after the change, not only a count, and signs nothing.
func TestReadersPreviewListsEveryReaderAndSubmitsNothing(t *testing.T) {
	r := newReadersRun(t)
	out, err := r.run("--add", readerHex(reader(4)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"+ reader " + readerHex(reader(4)), "  reader " + readerHex(reader(4)), "  reader " + strings.Repeat("02", 32), "not signed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the preview must contain %q, got:\n%s", want, out)
		}
	}
	if r.submitted != 0 {
		t.Fatal("the preview submitted a call")
	}
}

// The call is submitted once and the bundle that is written matches what the chain holds.
func TestReadersSubmitsThenWritesTheBundleTheChainHolds(t *testing.T) {
	r := newReadersRun(t)
	add := [][32]byte{reader(4)}
	r.onSubmit = func() { r.final(t, 2, add, nil) }
	if out, err := r.run("--add", readerHex(add[0]), "--yes", "--out", r.out); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b := r.load(t, r.out)
	if r.submitted != 1 || b.Version != 2 || bundleCommitment(b) != r.record.Commitment || len(b.Replicas) == 0 {
		t.Fatalf("submitted %d, bundle version %d", r.submitted, b.Version)
	}
}

// A run that stops after the submission (here the chain cannot be read) loses nothing: the same command writes the
// bundle at the version the chain holds, and submits nothing more. Version 3 is a call that was sent twice.
func TestReadersRunAgainAfterAStopWritesTheBundleWithoutASecondCall(t *testing.T) {
	for _, version := range []uint32{2, 3} {
		r := newReadersRun(t)
		add := [][32]byte{reader(4)}
		r.onSubmit = func() { r.readErr = errors.New("chain down") }
		if _, err := r.run("--add", readerHex(add[0]), "--yes", "--out", r.out); err == nil || !strings.Contains(err.Error(), "run the same command again") {
			t.Fatalf("a wait that ends must say how to go on, got %v", err)
		}
		if _, err := os.Stat(r.out); !os.IsNotExist(err) {
			t.Fatal("no bundle may be written before the change is final")
		}
		r.readErr = nil
		r.final(t, version, add, nil)
		if out, err := r.run("--add", readerHex(add[0]), "--yes", "--out", r.out); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if b := r.load(t, r.out); r.submitted != 1 || b.Version != version || bundleCommitment(b) != r.record.Commitment {
			t.Fatalf("submitted %d, bundle version %d, want version %d", r.submitted, b.Version, version)
		}
		// Another change on the same old bundle is still refused.
		if _, err := r.run("--add", readerHex(reader(5)), "--yes", "--out", r.out+".other"); err == nil || r.submitted != 1 {
			t.Fatalf("a different change on an old bundle must be refused, got %v", err)
		}
	}
}

// Removing a reader says how long it can still read, and that it keeps the decryption key.
func TestReadersRemovalStatesWhatTheRemovedReaderKeeps(t *testing.T) {
	r := newReadersRun(t)
	out, err := r.run("--add", readerHex(reader(4)), "--remove", hex.EncodeToString(bytes.Repeat([]byte{2}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "for 100 blocks") || !strings.Contains(out, "keeps the queue's private key") {
		t.Fatalf("got:\n%s", out)
	}
}
