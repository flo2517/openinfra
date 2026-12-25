package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestARotatedSignerWrapsEveryCallButATransfer(t *testing.T) {
	identity := [32]byte{7}
	call := []byte{networkValidatorPalletIndex, registerValidatorCallIndex, 1}
	transfer := []byte{balancesPalletIndex, transferAllowDeathCallIndex, 1}
	registrar := &Registrar{account: [32]byte{9}}
	if !bytes.Equal(registrar.signedCall(call), call) || registrar.Account() != registrar.account {
		t.Fatal("a key that was never rotated in does not act for itself")
	}
	registrar.actsFor = &identity
	want := append(append([]byte{keysPalletIndex, keysActAsCallIndex}, identity[:]...), call...)
	if !bytes.Equal(registrar.signedCall(call), want) {
		t.Fatalf("got %x, want %x", registrar.signedCall(call), want)
	}
	if !bytes.Equal(registrar.signedCall(transfer), transfer) {
		t.Fatal("a transfer is signed by the present key itself")
	}
	if registrar.Account() != identity {
		t.Fatal("the account is not the identity")
	}
}

// The layout the runtime signs over (pallet-keys rotation_message) and the
// Agent builds (agent-chain rotation.rs).
func TestKeyRotationMessageLayout(t *testing.T) {
	message := keyRotationMessage([32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}, 5, 6)
	if len(message) != 25+4*32+8 || string(message[:25]) != keyRotationDomain {
		t.Fatalf("got %d bytes", len(message))
	}
	for i := range 4 {
		if message[25+32*i] != byte(i+1) {
			t.Fatalf("part %d is out of place", i)
		}
	}
	if !bytes.Equal(message[25+4*32:], []byte{5, 0, 0, 0, 6, 0, 0, 0}) {
		t.Fatalf("got %x", message[25+4*32:])
	}
}

// storageNode answers the finalized head and storage reads from a map, one call
// at a time or in a batch.
func storageNode(t *testing.T, storage map[string][]byte) *RPCClient {
	t.Helper()
	type call struct {
		ID     uint64 `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	answer := func(c call) map[string]any {
		var result any
		switch c.Method {
		case "chain_getFinalizedHead":
			result = "0xhead"
		case "system_accountNextIndex":
			result = uint64(0)
		case "state_getStorage":
			key, _ := c.Params[0].(string)
			if value, ok := storage[key]; ok {
				result = "0x" + hex.EncodeToString(value)
			}
		default:
			t.Errorf("unexpected call %s", c.Method)
		}
		return map[string]any{"jsonrpc": "2.0", "id": c.ID, "result": result}
	}
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var batch []call
		if json.Unmarshal(body, &batch) == nil {
			out := make([]map[string]any, len(batch))
			for i, c := range batch {
				out[i] = answer(c)
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		var single call
		if err := json.Unmarshal(body, &single); err != nil {
			t.Errorf("decode the request: %v", err)
		}
		_ = json.NewEncoder(w).Encode(answer(single))
	}))
	t.Cleanup(node.Close)
	client, err := NewRPCClient(node.URL, node.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// Agents admit the holder of the present key, so that is what is pushed.
func TestARotatedValidatorIsPushedByItsPresentKey(t *testing.T) {
	first, second, present := [32]byte{1}, [32]byte{2}, [32]byte{3}
	set := append([]byte{2 << 2}, first[:]...)
	set = append(set, second[:]...)
	client := storageNode(t, map[string][]byte{
		networkValidatorStorageKey("ActiveValidatorSet"): set,
		currentKeyStorageKey(second):                     present[:],
	})
	keys, err := client.LatestActiveValidatorKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != first || keys[1] != present {
		t.Fatalf("got %x", keys)
	}
}

// A run after the rotation is over says so, whether or not the old key still
// leads anywhere, and submits nothing (the node refuses any other call).
func TestRotateKeyRunAgainAfterALaterRotationIsDone(t *testing.T) {
	identity, old, next, other := [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}
	// identity went from its own key to old, then to next.
	client := storageNode(t, map[string][]byte{
		MapStorageKey("Keys", "IdentityOfKey", next[:]): identity[:],
		MapStorageKey("Keys", "Rotations", identity[:]): {2, 0, 0, 0},
		keyHistoryStorageKey(identity, 0):               append(identity[:], make([]byte, 8)...),
		keyHistoryStorageKey(identity, 1):               append(old[:], make([]byte, 8)...),
	})
	retired := &Registrar{rpc: client, account: old}
	if err := retired.RotateKey(context.Background(), &Registrar{account: next}); err != nil {
		t.Fatalf("a finished rotation is not an error: %v", err)
	}
	// A key that never served this identity, retired or not: two files mixed up.
	stranger := &Registrar{rpc: client, account: other}
	if err := stranger.RotateKey(context.Background(), &Registrar{account: next}); err == nil {
		t.Fatal("a key that signs for another identity must be refused")
	}
}

func TestARotatedKeyIsRefusedApplyUpgrade(t *testing.T) {
	identity := [32]byte{7}
	registrar := &Registrar{account: [32]byte{9}, actsFor: &identity}
	_, err := registrar.ApplyUpgrade(context.Background(), []byte{1}, false)
	if err == nil || !strings.Contains(err.Error(), "any other funded key") {
		t.Fatalf("got %v", err)
	}
}

// Keys::Rotations is a u32 little-endian; no value is 0, and any other length is refused.
func TestDecodeRotationsReadsFourBytesLittleEndian(t *testing.T) {
	if n, err := decodeRotations([]byte{3, 0, 0, 0}); err != nil || n != 3 {
		t.Fatalf("want 3, got %d, %v", n, err)
	}
	if n, err := decodeRotations([]byte{0x01, 0x02, 0, 0}); err != nil || n != 0x0201 {
		t.Fatalf("little-endian: want 0x0201, got %#x, %v", n, err)
	}
	if n, err := decodeRotations(nil); err != nil || n != 0 {
		t.Fatalf("no value is counter 0, got %d, %v", n, err)
	}
	if _, err := decodeRotations([]byte{1, 2, 3}); err == nil {
		t.Fatal("a value of the wrong length must be an error")
	}
}

// A key rotated in acts for its identity once resolved, so the next rotation is signed for the account and not the key.
func TestAKeyRotatedInResolvesToItsIdentityForTheNextRotation(t *testing.T) {
	identity, first := [32]byte{1}, [32]byte{3}
	client := storageNode(t, map[string][]byte{
		MapStorageKey("Keys", "IdentityOfKey", first[:]): identity[:],
	})
	signer := &Registrar{rpc: client, account: first}
	if err := signer.ResolveIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if signer.Account() != identity {
		t.Fatalf("the rotated key acts for %x, want its identity %x", signer.Account(), identity)
	}
}
