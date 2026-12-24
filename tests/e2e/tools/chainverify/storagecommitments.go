package main

// storage-commitments: what suite 105 asserts about a storage commitment
// (ADR-080), read at the finalized head.

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/bits"
	"sort"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	// bucketStorageIndex is the runtime's pallet index of BucketStorage, and
	// commitmentHoldVariant its HoldReason::CommitmentDeposit.
	bucketStorageIndex    = 23
	commitmentHoldVariant = 1
	// A DayRecord: 36 bytes of passed rounds, 36 of failed, 36 disputed, then
	// 12 of challenged windows.
	dayRecordBytes = 120
)

// blake2128Concat is Substrate's Blake2_128Concat of a map key.
func blake2128Concat(value []byte) []byte {
	digest, _ := blake2b.New(16, nil) // a fixed, valid size
	_, _ = digest.Write(value)
	return append(digest.Sum(nil), value...)
}

func storagePrefix(pallet, item string) []byte {
	return append(twox128([]byte(pallet)), twox128([]byte(item))...)
}

type dayCounts struct {
	day                                  uint64
	passed, failed, disputed, challenged int
}

func countDay(day uint64, record []byte) (dayCounts, error) {
	if len(record) != dayRecordBytes {
		return dayCounts{}, fmt.Errorf("a day record of %d bytes", len(record))
	}
	ones := func(part []byte) (n int) {
		for _, b := range part {
			n += bits.OnesCount8(b)
		}
		return n
	}
	return dayCounts{
		day:        day,
		passed:     ones(record[0:36]),
		failed:     ones(record[36:72]),
		disputed:   ones(record[72:108]),
		challenged: ones(record[108:120]),
	}, nil
}

// commitmentHeld adds up the CommitmentDeposit holds in a Balances::Holds
// value: a compact count, then (pallet, reason, u64 amount) entries.
func commitmentHeld(value []byte) (uint64, error) {
	if len(value) == 0 {
		return 0, nil
	}
	if value[0]&3 != 0 {
		return 0, errors.New("more holds than this reader handles")
	}
	count, rest := int(value[0]>>2), value[1:]
	if len(rest) != count*10 {
		return 0, fmt.Errorf("%d holds in %d bytes", count, len(rest))
	}
	held := uint64(0)
	for ; len(rest) > 0; rest = rest[10:] {
		if rest[0] == bucketStorageIndex && rest[1] == commitmentHoldVariant {
			held += binary.LittleEndian.Uint64(rest[2:10])
		}
	}
	return held, nil
}

type chainReader struct {
	rpc     string
	timeout time.Duration
	head    string
}

func (r chainReader) storage(key []byte) ([]byte, error) {
	value, err := rpcCall(r.rpc, r.timeout, "state_getStorage",
		[]json.RawMessage{mustJSON("0x" + hex.EncodeToString(key)), mustJSON(r.head)})
	if err != nil || string(value) == "null" {
		return nil, err
	}
	text, err := jsonString(value)
	if err != nil || len(text) < 2 {
		return nil, errors.New("an unexpected storage value")
	}
	return hex.DecodeString(text[2:])
}

func accountFlagValue(name, value string) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("--%s must be 64 hex characters", name)
	}
	return decoded, nil
}

// runStorageCommitments prints, for one node and one tenant:
//
//	BOND <stake>|none          the node's provider bond
//	HELD <units>               the tenant's commitment deposits, all nodes
//	DAY <day> passed=<n> failed=<n> challenged=<n> disputed=<n>
func runStorageCommitments(args []string) error {
	fs := flag.NewFlagSet("storage-commitments", flag.ContinueOnError)
	nodeFlag := fs.String("node", "", "the storage node's 64-hex chain account")
	tenantFlag := fs.String("tenant", "", "the tenant's 64-hex chain account")
	rpc := fs.String("rpc", defaultRPCURL(), "the chain node's JSON-RPC endpoint")
	timeout := fs.Duration("timeout", 30*time.Second, "per-RPC deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	node, err := accountFlagValue("node", *nodeFlag)
	if err != nil {
		return err
	}
	tenant, err := accountFlagValue("tenant", *tenantFlag)
	if err != nil {
		return err
	}
	head, err := rpcCall(*rpc, *timeout, "chain_getFinalizedHead", nil)
	if err != nil {
		return err
	}
	headHash, err := jsonString(head)
	if err != nil {
		return err
	}
	chain := chainReader{rpc: *rpc, timeout: *timeout, head: headHash}

	bond, err := chain.storage(append(storagePrefix("ProviderRegistry", "ProviderBonds"), blake2128Concat(node)...))
	if err != nil {
		return err
	}
	if len(bond) < 8 {
		fmt.Println("BOND none")
	} else {
		fmt.Printf("BOND %d\n", binary.LittleEndian.Uint64(bond))
	}
	holds, err := chain.storage(append(storagePrefix("Balances", "Holds"), blake2128Concat(tenant)...))
	if err != nil {
		return err
	}
	held, err := commitmentHeld(holds)
	if err != nil {
		return err
	}
	fmt.Printf("HELD %d\n", held)

	prefix := append(storagePrefix("BucketStorage", "Days"), blake2128Concat(node)...)
	result, err := rpcCall(*rpc, *timeout, "state_getKeysPaged", []json.RawMessage{
		mustJSON("0x" + hex.EncodeToString(prefix)), mustJSON(1000), mustJSON(nil), mustJSON(headHash)})
	if err != nil {
		return err
	}
	var keys []string
	if err := json.Unmarshal(result, &keys); err != nil {
		return err
	}
	var days []dayCounts
	for _, text := range keys {
		if len(text) < 2 {
			return errors.New("an unexpected key")
		}
		key, err := hex.DecodeString(text[2:])
		if err != nil || len(key) != len(prefix)+16 {
			return errors.New("an unexpected day key")
		}
		record, err := chain.storage(key)
		if err != nil {
			return err
		}
		counts, err := countDay(binary.LittleEndian.Uint64(key[len(key)-8:]), record)
		if err != nil {
			return err
		}
		days = append(days, counts)
	}
	sort.Slice(days, func(i, j int) bool { return days[i].day < days[j].day })
	for _, d := range days {
		fmt.Printf("DAY %d passed=%d failed=%d challenged=%d disputed=%d\n",
			d.day, d.passed, d.failed, d.challenged, d.disputed)
	}
	return nil
}
