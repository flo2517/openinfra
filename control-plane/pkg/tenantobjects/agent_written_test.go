package tenantobjects

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
)

// agentWrittenDir holds the objects the Agent's own writer produced (written by the
// Rust test write_go_storage_fixture in agent-chain's observation_chain.rs), with test keys.
const agentWrittenDir = "testdata/agent-written"

type agentKeys struct {
	GenesisHex         string `json:"genesis_hex"`
	RecipientSeedHex   string `json:"recipient_seed_hex"`
	SignerPublicKeyHex string `json:"signer_public_key_hex"`
	LeaseID            uint64 `json:"lease_id"`
	Objects            []struct {
		Name string `json:"name"`
		File string `json:"file"`
	} `json:"objects"`
}

func loadAgentKeys(t *testing.T) agentKeys {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(agentWrittenDir, "keys.json"))
	if err != nil {
		t.Fatalf("read keys: %v", err)
	}
	var k agentKeys
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatalf("parse keys: %v", err)
	}
	return k
}

// End to end over the object store: the Agent's objects are put under their own names,
// fetched by the tenant's prefix read, and the reader opens them in order. The declared
// gap the Agent wrote must come out of the chain, byte for byte.
func TestAgentWrittenBatchesFetchedByPrefixVerifyAndShowTheGap(t *testing.T) {
	k := loadAgentKeys(t)
	f := newFixture(t, 3)
	ctx := context.Background()
	original := map[string][]byte{}
	for _, o := range k.Objects {
		body, err := os.ReadFile(filepath.Join(agentWrittenDir, o.File))
		if err != nil {
			t.Fatalf("read %s: %v", o.File, err)
		}
		original[o.Name] = body
		if _, err := f.store.Put(ctx, o.Name, bytes.NewReader(body), f.addresses(), false); err != nil {
			t.Fatalf("put %s: %v", o.Name, err)
		}
	}

	dir := t.TempDir()
	names, err := f.store.GetPrefix(ctx, fmt.Sprintf("observation/%d/stdout/", k.LeaseID), dir)
	if err != nil {
		t.Fatalf("get prefix: %v", err)
	}
	if len(names) != len(k.Objects) {
		t.Fatalf("fetched %d objects, want %d", len(names), len(k.Objects))
	}
	sort.Strings(names) // object names carry the first sequence, 20 digits: name order is chain order

	seed, _ := hex.DecodeString(k.RecipientSeedHex)
	key, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	genesisBytes, _ := hex.DecodeString(k.GenesisHex)
	var genesis [32]byte
	copy(genesis[:], genesisBytes)
	signer, _ := hex.DecodeString(k.SignerPublicKeyHex)

	var chain observationbatch.Chain
	var gaps []observationbatch.Gap
	for _, name := range names {
		blob, err := os.ReadFile(filepath.Join(dir, strings.ReplaceAll(name, "/", "_")))
		if err != nil {
			t.Fatalf("read fetched %s: %v", name, err)
		}
		if !bytes.Equal(blob, original[name]) {
			t.Fatalf("%s: the fetched bytes differ from the Agent's", name)
		}
		sealed, err := observationbatch.UnmarshalSealed(blob)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		opened, err := chain.Accept(key, genesis, signer, sealed)
		if err != nil {
			t.Fatalf("%s: chain refused the Agent's batch: %v", name, err)
		}
		gaps = append(gaps, opened.Gaps...)
	}
	if len(gaps) != 1 || gaps[0].FirstSequence != 1 || gaps[0].LastSequence != 1 ||
		gaps[0].DroppedRecords != 1 || gaps[0].DroppedBytes != 6 {
		t.Fatalf("declared gap = %+v, want sequence 1 with 1 record and 6 bytes", gaps)
	}
	if _, fromStart, started := chain.Coverage(); !started || !fromStart {
		t.Fatal("the chain must verify from sequence 0")
	}
	if last, _, _ := chain.Verified(); last != 5 {
		t.Fatalf("verified through %d, want 5", last)
	}
}
