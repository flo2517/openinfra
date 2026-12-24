package networkvalidator

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/storagevalidator"
	"github.com/openinfra/network/pkg/storagechallenge"
)

// storageChain answers the reads of one node with one commitment.
type storageChain struct {
	node       [32]byte
	seed       [32]byte
	currentKey map[string]string
	broken     bool
}

func (c *storageChain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&request)
	answer := map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": nil}
	commitment := blockchainbridge.MapStorageKey("BucketStorage", "Commitments", c.node[:]) +
		strings.Repeat("00", 16) + strings.Repeat("aa", 32)
	switch {
	case c.broken:
		delete(answer, "result")
		answer["error"] = map[string]any{"code": -1, "message": "broken"}
	case request.Method == "state_getKeysPaged":
		keys := []string{}
		if request.Params[2] == nil || request.Params[2] == "" {
			keys = []string{commitment}
		}
		answer["result"] = keys
	case request.Method == "state_getStorage":
		key, _ := request.Params[0].(string)
		switch {
		case key == commitment:
			// sequence, root, leaves, from window; no previous, no end.
			value := binary.LittleEndian.AppendUint64(nil, 1)
			value = append(value, make([]byte, 32)...)
			value = binary.LittleEndian.AppendUint64(value, 500)
			value = binary.LittleEndian.AppendUint64(value, 0)
			answer["result"] = "0x" + hex.EncodeToString(append(value, 0, 0))
		case len(key) == 2+2*48:
			answer["result"] = "0x" + hex.EncodeToString(c.seed[:])
		default:
			if value, found := c.currentKey[key]; found {
				answer["result"] = value
			}
		}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func TestAStorageChallengeIsDecidedOnce(t *testing.T) {
	node := [32]byte{7}
	// A round of a window the node is drawn in, and the seed that draws it.
	round := uint64(300)
	var seed [32]byte
	for !storagechallenge.Drawn(node, round/storagechallenge.WindowRounds, seed) {
		seed[0]++
		if seed[0] == 0 {
			seed[1]++
		}
	}
	chain := &storageChain{node: node, seed: seed, currentKey: map[string]string{}}
	server := httptest.NewServer(chain)
	defer server.Close()
	rpc, err := blockchainbridge.NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	self := [32]byte(private.Public().(ed25519.PublicKey))
	cfg := LoopConfig{Chain: rpc, Logger: slog.New(slog.DiscardHandler)}
	start := round * cfg.RoundLength.blocks()
	challenger := func(first uint64) *StorageChallenger {
		v, err := storagevalidator.New(storagevalidator.Config{Account: self, Key: private})
		if err != nil {
			t.Fatal(err)
		}
		s := NewStorageChallenger(v)
		s.observe(first)
		return s
	}
	key := roundKey{provider: node, round: round, dimension: blockchainbridge.DimensionStorage}
	claim := func(s *StorageChallenger, at uint64) (bool, error) {
		return s.claim(context.Background(), cfg, "0x00", at, key, func() [][32]byte { return [][32]byte{self} })
	}
	expected := func(s *StorageChallenger) bool {
		held := s.rounds[storageRound{node, round}]
		return held != nil && held.committee != nil
	}

	s := challenger(start - 1)
	if claimed, err := claim(s, start+1); !claimed || err != nil || !expected(s) {
		t.Fatalf("a round that starts: %v %v", claimed, err)
	}
	// Decided: the chain is not read again.
	chain.broken = true
	if claimed, err := claim(s, start+2); !claimed || err != nil || !expected(s) {
		t.Fatalf("a round already decided: %v %v", claimed, err)
	}
	chain.broken = false

	// Running when the process started, so maybe settled before a restart.
	s = challenger(start)
	if claimed, err := claim(s, start+1); !claimed || err != nil || expected(s) {
		t.Fatalf("a round already running: %v %v", claimed, err)
	}

	s = challenger(start - 1)
	if claimed, err := claim(s, start+openedWithin); !claimed || err != nil || expected(s) {
		t.Fatalf("too late: %v %v", claimed, err)
	}

	// Rotated: nodes would refuse the old key.
	rotated := blockchainbridge.MapStorageKey("Keys", "CurrentKey", self[:])
	chain.currentKey[rotated] = "0x" + strings.Repeat("11", 32)
	s = challenger(start - 1)
	if claimed, err := claim(s, start+1); !claimed || err != nil || expected(s) {
		t.Fatalf("a rotated key: %v %v", claimed, err)
	}
	delete(chain.currentKey, rotated)

	chain.broken = true
	s = challenger(start - 1)
	for try := 1; try < readTries; try++ {
		if _, err := claim(s, start+1); err == nil {
			t.Fatalf("try %d succeeded on a broken chain", try)
		}
	}
	if claimed, err := claim(s, start+1); !claimed || err != nil || expected(s) || len(s.failed) != 0 {
		t.Fatalf("after %d failed reads: %v %v", readTries, claimed, err)
	}
}

func TestOldStorageDaysAreSharedOut(t *testing.T) {
	var days []blockchainbridge.StorageDay
	for day := uint64(80); day < 102; day++ {
		days = append(days, blockchainbridge.StorageDay{Node: [32]byte{1}, Day: day})
	}
	// The first kept day is 100: each record before it falls to one validator,
	// and to another one the next day.
	holder := func(today uint64) map[uint64]int {
		taken := map[uint64]int{}
		for seat := range 3 {
			for _, record := range daysToRemove(days, 100, today, seat, 3) {
				if _, twice := taken[record.Day]; twice {
					t.Fatalf("day %d falls to two validators", record.Day)
				}
				taken[record.Day] = seat
			}
		}
		return taken
	}
	first, second := holder(190), holder(191)
	if len(first) != 20 || len(second) != 20 {
		t.Fatalf("%d and %d records taken, want 20", len(first), len(second))
	}
	for day, seat := range first {
		if day >= 100 || second[day] != (seat+1)%3 {
			t.Fatalf("day %d: seat %d then %d", day, seat, second[day])
		}
	}
}
