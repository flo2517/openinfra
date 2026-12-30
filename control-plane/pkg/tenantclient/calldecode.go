package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The tenant's call vocabulary, read back. DecodeCall takes the encoded call
// (pallet index, call index, SCALE arguments) and returns each argument in
// plain terms, so the tenant can see what they are about to sign before
// tenantctl signs it. It is deliberately narrow:
//   - only the calls in the generated manifest (sdk/metadata/tenant-calls.json)
//     are known; anything else is refused;
//   - every argument is read at its declared type, and a value that does not
//     fit that type (a bool that is not 0 or 1, a lease state that does not
//     exist, a locator that is not printable text) is refused;
//   - bytes left over after the last argument are refused.
// The table is pinned to the manifest by calldecode_test.go, so the two cannot
// drift apart silently.

type argKind int

const (
	kindBytes32 argKind = iota
	kindU8
	kindU16
	kindU32
	kindU64
	kindBool
	kindAccount
	kindLeaseState
	kindZoneBytes    // BoundedVec<u8>: a compact length, then the bytes
	kindLocators     // BoundedVec<[u8; 128], 2>: a compact count, then the locators
	kindRequirements // struct BoundedRequirements
	kindConstraints  // struct BoundedConstraints
	kindHashes       // BoundedVec<[u8; 32]>: a compact count, then the hashes
	kindDeliveries   // BoundedVec<BoundedDelivery>: a compact count, then one locator list per replica
)

type argSpec struct {
	Name string
	Kind argKind
}

type callSpec struct {
	Name   string
	Pallet byte
	Index  byte
	Args   []argSpec
}

// manifestCalls is the allowed vocabulary. Order does not matter for lookup;
// it follows the manifest for review.
var manifestCalls = []callSpec{
	// pallet-epoch: the database's record (ADR-076 Amendment 1). Create and remove only; advance is not in the vocabulary.
	{Name: "create", Pallet: EpochPalletIndex, Index: EpochCreateCallIndex, Args: []argSpec{
		{"resource", kindBytes32}, {"writer", kindAccount}, {"group_hash", kindBytes32},
	}},
	{Name: "remove", Pallet: EpochPalletIndex, Index: EpochRemoveCallIndex, Args: []argSpec{{"resource", kindBytes32}}},
	{Name: "schedule_workload", Pallet: SchedulingPalletIndex, Index: ScheduleWorkloadCallIndex, Args: []argSpec{
		{"workload_id_hash", kindBytes32}, {"profile", kindU8}, {"requirements", kindRequirements},
		{"constraints", kindConstraints}, {"duration", kindU32}, {"spec_version", kindU8}, {"delivery", kindLocators},
	}},
	{Name: "abandon_unstarted_lease", Pallet: SchedulingPalletIndex, Index: 1, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "cancel_unstarted_lease", Pallet: SchedulingPalletIndex, Index: CancelUnstartedLeaseCallIndex, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "confirm_deployed", Pallet: SchedulingPalletIndex, Index: 2, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "set_on_chain_scheduling", Pallet: SchedulingPalletIndex, Index: 3, Args: []argSpec{{"enabled", kindBool}}},
	{Name: "confirm_deployed_by_provider", Pallet: SchedulingPalletIndex, Index: 4, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "schedule_replica_group", Pallet: SchedulingPalletIndex, Index: 5, Args: []argSpec{
		{"group_commitment", kindBytes32}, {"workload_id_hashes", kindHashes}, {"deliveries", kindDeliveries},
		{"profile", kindU8}, {"requirements", kindRequirements}, {"constraints", kindConstraints},
		{"duration", kindU32}, {"spec_version", kindU8},
	}},
	{Name: "create_lease", Pallet: LeasePalletIndex, Index: 0, Args: []argSpec{
		{"lease_id", kindU64}, {"provider", kindAccount}, {"resource_hash", kindBytes32}, {"duration", kindU32},
	}},
	{Name: "activate_lease", Pallet: LeasePalletIndex, Index: 3, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "expire_lease", Pallet: LeasePalletIndex, Index: 4, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "dispute_lease", Pallet: LeasePalletIndex, Index: 5, Args: []argSpec{{"lease_id", kindU64}, {"reason_hash", kindBytes32}}},
	{Name: "resolve_lease_dispute", Pallet: LeasePalletIndex, Index: 6, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "request_completion", Pallet: LeasePalletIndex, Index: RequestCompletionCallIndex, Args: []argSpec{{"lease_id", kindU64}}},
	{Name: "close_unstarted_lease", Pallet: LeasePalletIndex, Index: 7, Args: []argSpec{{"lease_id", kindU64}}},
}

var leaseStateNames = []string{"Created", "Active", "Completed", "Expired", "Disputed"}

// DecodedArg is one argument as the tenant reads it.
type DecodedArg struct {
	Name  string
	Value string
}

// DecodedCall is a manifest call with its arguments read back.
type DecodedCall struct {
	Name   string
	Pallet byte
	Index  byte
	Args   []DecodedArg
}

// ErrCallRefused is returned for anything DecodeCall will not show as a known call.
var ErrCallRefused = errors.New("call refused")

// DecodeCall reads an encoded call against the manifest. It never returns a
// partly decoded call: the result is complete or an error.
func DecodeCall(raw []byte) (DecodedCall, error) {
	if len(raw) < 2 {
		return DecodedCall{}, fmt.Errorf("%w: the call is %d bytes, too short for a pallet and call index", ErrCallRefused, len(raw))
	}
	pallet, index := raw[0], raw[1]
	spec, ok := lookupCall(pallet, index)
	if !ok {
		return DecodedCall{}, fmt.Errorf("%w: pallet %d call %d is not in the tenant's manifest", ErrCallRefused, pallet, index)
	}
	r := &scaleReader{buf: raw[2:]}
	out := DecodedCall{Name: spec.Name, Pallet: pallet, Index: index}
	for _, arg := range spec.Args {
		value, err := readArg(r, arg.Kind)
		if err != nil {
			return DecodedCall{}, fmt.Errorf("%w: %s.%s: %v", ErrCallRefused, spec.Name, arg.Name, err)
		}
		out.Args = append(out.Args, DecodedArg{Name: arg.Name, Value: value})
	}
	if r.remaining() != 0 {
		return DecodedCall{}, fmt.Errorf("%w: %s has %d bytes left after its last argument", ErrCallRefused, spec.Name, r.remaining())
	}
	return out, nil
}

func lookupCall(pallet, index byte) (callSpec, bool) {
	for _, c := range manifestCalls {
		if c.Pallet == pallet && c.Index == index {
			return c, true
		}
	}
	return callSpec{}, false
}

type scaleReader struct {
	buf []byte
	pos int
}

func (r *scaleReader) remaining() int { return len(r.buf) - r.pos }

func (r *scaleReader) take(n int) ([]byte, error) {
	if n < 0 || r.remaining() < n {
		return nil, fmt.Errorf("needs %d bytes, %d left", n, r.remaining())
	}
	out := r.buf[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

// compact reads a SCALE compact integer. Big-integer mode is refused: no
// field of this vocabulary can need it, so it is a sign of a bad encoding.
func (r *scaleReader) compact() (uint64, error) {
	first, err := r.take(1)
	if err != nil {
		return 0, err
	}
	switch first[0] & 0b11 {
	case 0b00:
		return uint64(first[0] >> 2), nil
	case 0b01:
		rest, err := r.take(1)
		if err != nil {
			return 0, err
		}
		v := uint64(first[0]) | uint64(rest[0])<<8
		return v >> 2, nil
	case 0b10:
		rest, err := r.take(3)
		if err != nil {
			return 0, err
		}
		v := uint64(first[0]) | uint64(rest[0])<<8 | uint64(rest[1])<<16 | uint64(rest[2])<<24
		return v >> 2, nil
	default:
		return 0, errors.New("big-integer compact encoding is not used by this vocabulary")
	}
}

func readArg(r *scaleReader, kind argKind) (string, error) {
	switch kind {
	case kindBytes32:
		b, err := r.take(32)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("0x%x", b), nil
	case kindAccount:
		b, err := r.take(32)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("0x%x (account)", b), nil
	case kindU8:
		b, err := r.take(1)
		if err != nil {
			return "", err
		}
		return strconv.Itoa(int(b[0])), nil
	case kindU16:
		b, err := r.take(2)
		if err != nil {
			return "", err
		}
		return strconv.Itoa(int(binary.LittleEndian.Uint16(b))), nil
	case kindU32:
		b, err := r.take(4)
		if err != nil {
			return "", err
		}
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b)), 10), nil
	case kindU64:
		b, err := r.take(8)
		if err != nil {
			return "", err
		}
		return strconv.FormatUint(binary.LittleEndian.Uint64(b), 10), nil
	case kindBool:
		b, err := r.take(1)
		if err != nil {
			return "", err
		}
		switch b[0] {
		case 0:
			return "false", nil
		case 1:
			return "true", nil
		}
		return "", fmt.Errorf("a bool must be 0 or 1, got %d", b[0])
	case kindLeaseState:
		b, err := r.take(1)
		if err != nil {
			return "", err
		}
		if int(b[0]) >= len(leaseStateNames) {
			return "", fmt.Errorf("lease state %d does not exist", b[0])
		}
		return leaseStateNames[b[0]], nil
	case kindZoneBytes:
		text, err := readText(r)
		if err != nil {
			return "", err
		}
		return text, nil
	case kindLocators:
		n, err := r.compact()
		if err != nil {
			return "", err
		}
		if n > MaxDeliveryLocators {
			return "", fmt.Errorf("%d delivery locators, at most %d are allowed", n, MaxDeliveryLocators)
		}
		parts := make([]string, 0, n)
		for i := uint64(0); i < n; i++ {
			b, err := r.take(LocatorLen)
			if err != nil {
				return "", err
			}
			text, err := plainText(bytes.TrimRight(b, "\x00"))
			if err != nil {
				return "", fmt.Errorf("delivery locator %d: %v", i, err)
			}
			parts = append(parts, strconv.Quote(text))
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	case kindHashes:
		return readList(r, kindBytes32)
	case kindDeliveries:
		return readList(r, kindLocators)
	case kindRequirements:
		return readStruct(r, []argSpec{{"cpu_millicores", kindU32}, {"ram_mb", kindU64}, {"storage_gb", kindU64}, {"gpu_count", kindU8}})
	case kindConstraints:
		return readStruct(r, []argSpec{{"required_zone", kindZoneBytes}, {"min_reputation_bps", kindU16}, {"requires_vm", kindBool}})
	}
	return "", fmt.Errorf("unknown argument kind %d", kind)
}

func readStruct(r *scaleReader, fields []argSpec) (string, error) {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		v, err := readArg(r, f.Kind)
		if err != nil {
			return "", fmt.Errorf("%s: %v", f.Name, err)
		}
		parts = append(parts, f.Name+"="+v)
	}
	return "{" + strings.Join(parts, ", ") + "}", nil
}

// readList reads a compact count, at most one entry per replica, then that
// many values of one kind.
func readList(r *scaleReader, kind argKind) (string, error) {
	n, err := r.compact()
	if err != nil {
		return "", err
	}
	if n > blockchainbridge.MaxReplicasPerGroup {
		return "", fmt.Errorf("%d entries, at most %d replicas are allowed", n, blockchainbridge.MaxReplicasPerGroup)
	}
	parts := make([]string, 0, n)
	for i := uint64(0); i < n; i++ {
		value, err := readArg(r, kind)
		if err != nil {
			return "", fmt.Errorf("entry %d: %v", i, err)
		}
		parts = append(parts, value)
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

// readText reads a compact-length byte vector and returns it as printable text.
func readText(r *scaleReader) (string, error) {
	n, err := r.compact()
	if err != nil {
		return "", err
	}
	b, err := r.take(int(n))
	if err != nil {
		return "", err
	}
	text, err := plainText(b)
	if err != nil {
		return "", err
	}
	return strconv.Quote(text), nil
}

// plainText accepts printable ASCII only: a tenant must be able to read every
// byte it confirms, so anything else is refused rather than shown as escapes.
func plainText(b []byte) (string, error) {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return "", fmt.Errorf("byte 0x%02x is not printable ASCII", c)
		}
	}
	return string(b), nil
}

// Submit signs and submits an already encoded call for the tenant's account,
// after the same runtime and genesis checks the other signed calls make. It
// does not wait for finality: the caller shows the returned extrinsic hash.
func (c *Client) SubmitCall(ctx context.Context, call []byte) (string, error) {
	// The runtime pair is checked here and signed as the constants, so the signature covers
	// the pair that was checked, not a second read. The genesis is the pinned one: signingGenesis
	// refuses a node that differs from the pin.
	if err := c.EnsureVersion(ctx); err != nil {
		return "", err
	}
	version := blockchainbridge.RuntimeVersion{SpecVersion: SupportedSpecVersion, TransactionVersion: SupportedTransactionVersion}
	genesis, err := c.signingGenesis(ctx)
	if err != nil {
		return "", err
	}
	nonce, err := c.AccountNonce(ctx)
	if err != nil {
		return "", err
	}
	hash, err := c.SignAndSubmit(ctx, call, nonce, version, genesis)
	if err != nil {
		return "", fmt.Errorf("submit call: %w", err)
	}
	return hash, nil
}
