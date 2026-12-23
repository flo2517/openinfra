package tenantcall

import (
	"errors"
	"os"
	"testing"
)

// buildExtrinsic encodes a signed v4 extrinsic the way the Agent does
// (agent-chain codec.rs build_signed_extrinsic), for the reader to decode back.
func buildExtrinsic(account Account, era [2]byte, nonce, tip byte, call []byte) []byte {
	extra := []byte{era[0], era[1], nonce << 2, tip << 2}
	body := []byte{0x84, 0x00}
	body = append(body, account[:]...)
	body = append(body, 0x00)
	body = append(body, make([]byte, 64)...)
	body = append(body, extra...)
	body = append(body, call...)
	return append(compactLen(len(body)), body...)
}

// compactLen is the SCALE compact encoding of a length (single, two or four byte modes).
func compactLen(n int) []byte {
	switch {
	case n < 1<<6:
		return []byte{byte(n << 2)}
	case n < 1<<14:
		v := uint16(n<<2) | 0b01
		return []byte{byte(v), byte(v >> 8)}
	default:
		v := uint32(n<<2) | 0b10
		return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	}
}

func TestARequestCompletionDecodesWithItsSigner(t *testing.T) {
	call := []byte{PalletLease, CallRequestCompletion, 7, 0, 0, 0, 0, 0, 0, 0}
	ext := buildExtrinsic(Account{0xC0}, [2]byte{0x65, 0x02}, 3, 0, call)
	d, err := DecodeSignedExtrinsic(ext)
	if err != nil {
		t.Fatal(err)
	}
	if d.Signer != (Account{0xC0}) || d.Nonce != 3 {
		t.Fatalf("signer or nonce wrong: %+v", d)
	}
	lease, ok, err := LeaseCompletion(d.Call)
	if err != nil || !ok || lease != 7 {
		t.Fatalf("lease %d ok %v err %v", lease, ok, err)
	}
}

func TestAnImmortalEraIsRefused(t *testing.T) {
	ext := buildExtrinsic(Account{0xC0}, [2]byte{0x00, 0x00}, 0, 0, []byte{PalletLease, CallRequestCompletion, 1, 0, 0, 0, 0, 0, 0, 0})
	if _, err := DecodeSignedExtrinsic(ext); !errors.Is(err, ErrUnknownEnvelope) {
		t.Fatalf("an immortal era must be refused: %v", err)
	}
}

func TestAnUnknownVersionByteIsRefused(t *testing.T) {
	ext := buildExtrinsic(Account{0xC0}, [2]byte{0x65, 0x02}, 0, 0, []byte{PalletLease, CallRequestCompletion, 1, 0, 0, 0, 0, 0, 0, 0})
	ext[2] = 0x04 // unsigned, not the signed form
	if _, err := DecodeSignedExtrinsic(ext); !errors.Is(err, ErrUnknownEnvelope) {
		t.Fatalf("an unknown version must be refused: %v", err)
	}
}

func TestAnotherCallIsNotACompletion(t *testing.T) {
	lease, ok, err := LeaseCompletion([]byte{PalletLease, 3, 1, 0, 0, 0, 0, 0, 0, 0})
	if ok || err != nil || lease != 0 {
		t.Fatalf("activate_lease must not count: ok %v err %v", ok, err)
	}
}

// The committed schedule_workload fixture: its first argument is the
// commitment the lease is matched by.
func TestTheCommittedScheduleFixtureGivesItsCommitment(t *testing.T) {
	b, err := os.ReadFile("../../../provider-agent/crates/agent-chain/testdata/runtime-fixtures/call_schedule_workload.bin")
	if err != nil {
		t.Fatal(err)
	}
	hash, ok, err := ScheduledResourceHash(b)
	if err != nil || !ok {
		t.Fatalf("ok %v err %v", ok, err)
	}
	if hash[0] != 0x44 {
		t.Fatalf("first argument is %x", hash[:4])
	}
}

// The committed confirm fixture is not a schedule or a completion.
func TestTheCommittedConfirmFixtureIsNeitherCall(t *testing.T) {
	b, err := os.ReadFile("../../../provider-agent/crates/agent-chain/testdata/runtime-fixtures/call_confirm_deployed_by_provider.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ScheduledResourceHash(b); ok {
		t.Fatal("a confirm is not a schedule")
	}
	if _, ok, _ := LeaseCompletion(b); ok {
		t.Fatal("a confirm is not a completion")
	}
}
