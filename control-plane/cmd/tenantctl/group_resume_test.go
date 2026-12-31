package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

// groupChain answers the reads schedule-group makes, and when a call is
// submitted it writes the group record the pallet would write, so a second run
// finds the request already placed.
type groupChain struct {
	mu        sync.Mutex
	storage   map[string][]byte
	submitted int
}

func (g *groupChain) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
			ID     any               `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var result any
		g.mu.Lock()
		switch req.Method {
		case "chain_getFinalizedHead":
			result = "0x" + strings.Repeat("07", 32)
		case "chain_getHeader":
			result = map[string]any{"parentHash": "0x" + strings.Repeat("07", 32), "number": "0x64",
				"stateRoot": "0x" + strings.Repeat("07", 32), "extrinsicsRoot": "0x" + strings.Repeat("07", 32)}
		case "chain_getBlockHash":
			var number uint64
			_ = json.Unmarshal(req.Params[0], &number)
			if number == 0 {
				result = "0x" + strings.Repeat("cc", 32)
			} else {
				result = "0x" + strings.Repeat("07", 32)
			}
		case "state_getRuntimeVersion":
			result = map[string]any{"specVersion": 48, "transactionVersion": 29}
		case "system_accountNextIndex":
			result = 0
		case "state_getStorage":
			var key string
			_ = json.Unmarshal(req.Params[0], &key)
			if v, ok := g.storage[key]; ok {
				result = "0x" + hex.EncodeToString(v)
			}
		case "author_submitExtrinsic":
			var ext string
			_ = json.Unmarshal(req.Params[0], &ext)
			g.submitted++
			g.recordPlacement(t, ext)
			result = "0x" + strings.Repeat("11", 32)
		default:
			http.Error(w, "unsupported method "+req.Method, http.StatusBadRequest)
			g.mu.Unlock()
			return
		}
		g.mu.Unlock()
		resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
	}
}

// recordPlacement stores the group record for the call in a submitted extrinsic:
// request hash, the replicas' spec hashes, and one lease id per replica.
func (g *groupChain) recordPlacement(t *testing.T, hexExtrinsic string) {
	raw, err := hex.DecodeString(strings.TrimPrefix(hexExtrinsic, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	body := raw[compactLen(raw):]
	account := body[2:34]
	call := callAfterExtra(t, body)
	commitment := call[2:34]
	replicas := int(call[34] >> 2)
	hashes := call[35 : 35+32*replicas]
	requestHash := blockchainbridge.ReplicaGroupRequestHash(call)
	record := append([]byte{}, requestHash[:]...)
	record = append(record, byte(replicas<<2))
	record = append(record, hashes...)
	record = append(record, byte(replicas<<2))
	for i := 0; i < replicas; i++ {
		var lid [8]byte
		binary.LittleEndian.PutUint64(lid[:], uint64(7+i))
		record = append(record, lid[:]...)
	}
	var acc, com [32]byte
	copy(acc[:], account)
	copy(com[:], commitment)
	g.storage[string(blockchainbridge.ScheduledGroupStorageKey(acc, com))] = record
}

// callAfterExtra returns the call that follows the extrinsic's signature and
// extra fields: a mortal era (two bytes), a compact nonce and a compact tip.
func callAfterExtra(t *testing.T, body []byte) []byte {
	t.Helper()
	pos := 1 + 1 + 32 + 1 + 64 + 2
	pos += compactLen(body[pos:])
	pos += compactLen(body[pos:])
	return body[pos:]
}

func compactLen(b []byte) int {
	switch b[0] & 3 {
	case 0:
		return 1
	case 1:
		return 2
	case 2:
		return 4
	default:
		return 1 + int(b[0]>>2) + 4
	}
}

// Through the command: a request placed while scheduling was on resumes with it
// switched off. Nothing is signed, and the refusal for a switched-off chain does
// not appear: the run goes on to delivery.
func TestScheduleGroupResumesAPlacedGroupWithSchedulingOff(t *testing.T) {
	chain := &groupChain{storage: map[string][]byte{}}
	server := httptest.NewServer(chain.handler(t))
	defer server.Close()
	dir := t.TempDir()
	wallet := writeWallet(t, dir, false)
	flagKey := blockchainbridge.OnChainSchedulingEnabledStorageKey()
	chain.storage[flagKey] = []byte{1}
	// The tenant's account, derived from the wallet's seed, holds funds for the deposit.
	account, err := tenantclient.AccountFromSeed(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	balance := make([]byte, 80)
	binary.LittleEndian.PutUint64(balance[16:24], 1_000_000_000_000)
	chain.storage[blockchainbridge.MapStorageKey("System", "Account", account[:])] = balance

	args := []string{
		"--wallet", wallet,
		"--chain", server.URL,
		"--mailboxes", "https://mailbox.example:8081", "--mailbox-ca", groupMailboxCA(t),
		"--image", "docker.io/library/busybox@sha256:" + strings.Repeat("a", 64),
		"--cpu-millicores", "500", "--ram-mb", "128", "--storage-gb", "1",
		"--duration-blocks", "5000",
		"--workload-ids", "e2e00000-0000-4000-8000-0000000000d1",
		"--wait-secs", "2",
	}
	var out, errOut bytes.Buffer
	// The first run places the group; delivery then has no lease to deliver to, so it fails.
	_ = runScheduleGroup(args, &out, &errOut)
	chain.mu.Lock()
	if chain.submitted != 1 {
		chain.mu.Unlock()
		t.Fatalf("the first run must place the group once, got %d submissions", chain.submitted)
	}
	chain.mu.Unlock()

	chain.mu.Lock()
	chain.storage[flagKey] = []byte{0}
	chain.mu.Unlock()
	out.Reset()
	errOut.Reset()
	err = runScheduleGroup(args, &out, &errOut)
	if errors.Is(err, tenantclient.ErrGroupSchedulingDisabled) || errors.Is(err, tenantclient.ErrGroupCallUnavailable) {
		t.Fatalf("a placed group must resume with scheduling off, got %v", err)
	}
	if err == nil || !strings.Contains(out.String(), "already placed") {
		t.Fatalf("the resume must say the request is placed and go on to delivery: err=%v out=%q", err, out.String())
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if chain.submitted != 1 {
		t.Fatalf("no second signature with scheduling off: %d submissions", chain.submitted)
	}
}
