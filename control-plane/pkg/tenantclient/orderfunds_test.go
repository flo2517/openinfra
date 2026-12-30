package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestOrderFeesAreThoseTheRuntimeComputes(t *testing.T) {
	raw, err := os.ReadFile("../../../sdk/vectors/order-fees.json")
	if err != nil {
		t.Fatal(err)
	}
	var known struct {
		Order  uint64   `json:"order"`
		Groups []uint64 `json:"groups"`
	}
	if err := json.Unmarshal(raw, &known); err != nil {
		t.Fatal(err)
	}
	if known.Order != orderFeeAtSigning || !slices.Equal(known.Groups, groupFeesAtSigning[:]) {
		t.Fatalf("the runtime computes %d and %v, this client knows %d and %v",
			known.Order, known.Groups, orderFeeAtSigning, groupFeesAtSigning)
	}
	if len(groupFeesAtSigning) != blockchainbridge.MaxReplicasPerGroup {
		t.Fatalf("%d group sizes, the runtime takes %d", len(groupFeesAtSigning), blockchainbridge.MaxReplicasPerGroup)
	}
}

func TestAnOrderIsRefusedBeforeSigningWhenItsFeesAreNotCovered(t *testing.T) {
	const locator = "https://mailbox.example:8081"
	spec, salt := groupSpec("e2e00000-0000-4000-8000-0000000000b2"), make([]byte, SaltLen)
	single := func(client *Client) error {
		_, err := Submit(context.Background(), client, SubmitOptions{Spec: spec, Salt: salt,
			Params: groupParams(locator), NoDeliver: true,
			WaitTimeout: 20 * time.Millisecond, PollInterval: 5 * time.Millisecond})
		return err
	}
	group := func(client *Client) error {
		_, err := SubmitGroup(context.Background(), client, GroupSubmitOptions{Replicas: []SpecInputs{spec},
			Salts: [][]byte{salt}, Params: groupParams(locator), NoDeliver: true,
			WaitTimeout: 20 * time.Millisecond, PollInterval: 5 * time.Millisecond})
		return err
	}
	for name, order := range map[string]struct {
		submit func(*Client) error
		need   uint64
	}{"order": {single, RequiredOrderBalance(1)}, "group": {group, RequiredGroupBalance(1, 1)}} {
		for _, short := range []uint64{0, 1} {
			chain := newFakeChain()
			chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
			chain.free = order.need - short
			err := order.submit(refusalClient(t, chain))
			if short == 0 && len(chain.submitted) != 1 {
				t.Errorf("%s: a covered order was not sent: %v", name, err)
			}
			if short == 1 && (len(chain.submitted) != 0 || err == nil || !strings.Contains(err.Error(), "Nothing was signed")) {
				t.Errorf("%s: one unit short, %d sent: %v", name, len(chain.submitted), err)
			}
		}
	}
}

// A placed order is finished without a second signature: its customer may have no fee left to hold.
func TestAPlacedOrderIsResumedWithoutSigningAgain(t *testing.T) {
	spec, salt := groupSpec("e2e00000-0000-4000-8000-0000000000b3"), make([]byte, SaltLen)
	specBytes, err := BuildSpecBytes(spec, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)
	run := func(consumer func([32]byte) []byte) (int, error) {
		chain := newFakeChain()
		chain.free = 0
		client := refusalClient(t, chain)
		decision := binary.LittleEndian.AppendUint64(nil, 77)
		chain.storage[blockchainbridge.MapStorageKey("Scheduling", "ScheduledWorkloads", specHash[:])] =
			append(decision, consumer(client.Account())...)
		_, err := Submit(context.Background(), client, SubmitOptions{Spec: spec, Salt: salt,
			Params: groupParams("https://mailbox.example:8081"), NoDeliver: true})
		return len(chain.submitted), err
	}
	sent, err := run(func(account [32]byte) []byte { return account[:] })
	if sent != 0 || err == nil || !strings.Contains(err.Error(), "lease 77") {
		t.Fatalf("a placed order must go on with its lease: %d sent, %v", sent, err)
	}
	sent, err = run(func([32]byte) []byte { return bytes.Repeat([]byte{9}, 32) })
	if sent != 0 || err == nil || !strings.Contains(err.Error(), ErrConsumerMismatch.Error()) {
		t.Fatalf("another account's order: %d sent, %v", sent, err)
	}
}
