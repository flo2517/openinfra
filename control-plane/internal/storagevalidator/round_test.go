package storagevalidator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/pkg/storagechallenge"
)

type preparedBlob struct {
	ID     string `json:"id"`
	Root   string `json:"root"`
	Leaves uint64 `json:"leaves"`
}

// run executes the node binary with input as its JSON argument and reads the
// JSON it prints into out.
func run(t *testing.T, binary, command, dir string, input, out any) {
	t.Helper()
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, command+".json")
	if err := os.WriteFile(file, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, command, dir, file)
	cmd.Stderr = os.Stderr
	printed, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v", command, err)
	}
	if err := json.Unmarshal(printed, out); err != nil {
		t.Fatalf("%s printed %q: %v", command, printed, err)
	}
}

// TestARoundWithTheNode runs a round between five validators and the node of
// the Rust crate agent-storage, then another after the node has lost one blob.
// It runs only when given the node's test binary:
//
//	(cd provider-agent && cargo build -p agent-storage --example challenged_node)
//	cd control-plane && OPENINFRA_STORAGE_NODE_BIN=$PWD/../provider-agent/target/debug/examples/challenged_node \
//	    go test -run TestARoundWithTheNode -v ./internal/storagevalidator/
func TestARoundWithTheNode(t *testing.T) {
	binary := os.Getenv("OPENINFRA_STORAGE_NODE_BIN")
	if binary == "" {
		t.Skip("OPENINFRA_STORAGE_NODE_BIN is not set")
	}
	dir := t.TempDir()

	// Two tenants. The first has a blob large enough for its leaf hashes to be
	// kept on disk; the second has four of one size, one of which will be lost.
	sizes := [][]int{{100, 3<<20 + 7, 5000}, {64 << 10, 64 << 10, 64 << 10, 64 << 10}}
	owners := []Hash{{0xa1}, {0xb2}}
	tenants := []Hash{{0x01}, {0x02}}
	var data [][][]byte
	type plannedOwner struct {
		Owner string   `json:"owner"`
		Files []string `json:"files"`
	}
	var plan struct {
		Owners []plannedOwner `json:"owners"`
	}
	for i, of := range sizes {
		planned := plannedOwner{Owner: hex.EncodeToString(owners[i][:])}
		var blobs [][]byte
		for k, size := range of {
			blob := make([]byte, size)
			if _, err := rand.Read(blob); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, hex.EncodeToString([]byte{byte(i), byte(k)}))
			if err := os.WriteFile(path, blob, 0o600); err != nil {
				t.Fatal(err)
			}
			blobs = append(blobs, blob)
			planned.Files = append(planned.Files, path)
		}
		data = append(data, blobs)
		plan.Owners = append(plan.Owners, planned)
	}
	var prepared struct {
		Key   string           `json:"key"`
		Blobs [][]preparedBlob `json:"blobs"`
	}
	run(t, binary, "prepare", dir, plan, &prepared)
	nodeKey, err := hex.DecodeString(prepared.Key)
	if err != nil {
		t.Fatal(err)
	}

	// The validators compute each commitment from the bytes, not from what the
	// node says.
	var commitments []Commitment
	var held []map[string]any
	for i, blobs := range data {
		var trees []storagechallenge.Blob
		for k, bytes := range blobs {
			id, err := hex.DecodeString(prepared.Blobs[i][k].ID)
			if err != nil {
				t.Fatal(err)
			}
			blob, err := storagechallenge.NewBlob(Hash(id), bytes)
			if err != nil {
				t.Fatal(err)
			}
			if root := blob.Root(); hex.EncodeToString(root[:]) != prepared.Blobs[i][k].Root {
				t.Fatalf("tenant %d, blob %d: the two sides compute another challenge root", i, k)
			}
			trees = append(trees, blob)
		}
		tree, err := storagechallenge.NewTree(trees)
		if err != nil {
			t.Fatal(err)
		}
		commitments = append(commitments, Commitment{Tenant: tenants[i], Commitment: tree.Commitment()})
		held = append(held, map[string]any{
			"tenant": hex.EncodeToString(tenants[i][:]), "owner": hex.EncodeToString(owners[i][:]),
			"blobs": prepared.Blobs[i],
		})
	}

	genesis, seed, account := Hash{1}, Hash{2}, Hash{0x11}
	clock := &clock{now: time.Now()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var validators []*Validator
	var committee []map[string]string
	for range 5 {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		v, err := New(Config{Genesis: genesis, Account: Hash(public), Key: private, Now: clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() { served <- v.Serve(ctx, listener) }()
		t.Cleanup(func() {
			cancel()
			if err := <-served; err != nil {
				t.Error(err)
			}
		})
		validators = append(validators, v)
		committee = append(committee, map[string]string{
			"account": hex.EncodeToString(public), "key": hex.EncodeToString(public),
			"address": listener.Addr().String(),
		})
	}

	round := func(number uint64) (answers []*string, outcomes []Outcome) {
		for _, v := range validators {
			err := v.Expect(Assignment{
				Round: number, Seed: seed, Node: account, NodeKey: nodeKey,
				Commitments: commitments, Opened: clock.Now(),
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		run(t, binary, "attend", dir, map[string]any{
			"genesis": hex.EncodeToString(genesis[:]), "round": number,
			"seed": hex.EncodeToString(seed[:]), "node": hex.EncodeToString(account[:]),
			"held": held, "validators": committee,
		}, &answers)
		// Past every deadline, for the validators that had no answer.
		clock.advance(10 * time.Minute)
		for i, v := range validators {
			out, err := v.Settle()
			if err != nil {
				t.Fatal(err)
			}
			if len(out) != 1 {
				t.Fatalf("validator %d: %d outcomes", i, len(out))
			}
			outcomes = append(outcomes, out[0])
		}
		return answers, outcomes
	}

	answers, outcomes := round(1)
	for i, out := range outcomes {
		if answers[i] != nil || out.ScoreBps != 10_000 || out.Abstain {
			t.Fatalf("validator %d, whole node: %+v, node said %v", i, out, deref(answers[i]))
		}
	}

	lost := filepath.Join(dir, "store", "blobs", hex.EncodeToString(owners[1][:]), prepared.Blobs[1][2].ID)
	if err := os.Remove(lost); err != nil {
		t.Fatal(err)
	}
	// The validators' clock is now ahead of the node's, by less than a TLS
	// statement's hour allows.
	answers, outcomes = round(2)
	for i, out := range outcomes {
		if answers[i] == nil || out.ScoreBps != 0 || out.Abstain {
			t.Fatalf("validator %d, one blob lost: %+v", i, out)
		}
		t.Logf("validator %d: score %d (%s); node: %s", i, out.ScoreBps, out.Reason, *answers[i])
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
