package tenantcall

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Pallet and call indexes, as the runtime encodes them. The scheduling and
// lease indexes are pinned by the committed call fixtures
// (provider-agent/crates/agent-chain/testdata/runtime-fixtures); a new runtime
// adds its own row, and an unknown index is refused.
const (
	PalletScheduling byte = 0x13 // 19
	PalletLease      byte = 0x0c // 12

	CallScheduleWorkload  byte = 0 // scheduling
	CallRequestCompletion byte = 2 // lease
)

// ErrUnknownEnvelope refuses an extrinsic whose envelope is not the signed
// v4 Ed25519 form this reader knows.
var ErrUnknownEnvelope = errors.New("tenantcall: unknown extrinsic envelope refused")

// SignedExtrinsic is one decoded signed extrinsic of a block body.
type SignedExtrinsic struct {
	Signer Account
	Era    [2]byte // mortal era; an immortal era is refused
	Nonce  uint64
	Tip    uint64
	Call   []byte // pallet index, call index, arguments
}

// readCompact decodes a SCALE compact integer and returns it with the number of
// bytes it used.
func readCompact(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("%w: compact is empty", ErrUnknownEnvelope)
	}
	switch b[0] & 0b11 {
	case 0b00:
		return uint64(b[0] >> 2), 1, nil
	case 0b01:
		if len(b) < 2 {
			return 0, 0, fmt.Errorf("%w: compact truncated", ErrUnknownEnvelope)
		}
		return uint64(binary.LittleEndian.Uint16(b[:2]) >> 2), 2, nil
	case 0b10:
		if len(b) < 4 {
			return 0, 0, fmt.Errorf("%w: compact truncated", ErrUnknownEnvelope)
		}
		return uint64(binary.LittleEndian.Uint32(b[:4]) >> 2), 4, nil
	default:
		n := int(b[0]>>2) + 4
		if n > 8 || len(b) < 1+n {
			return 0, 0, fmt.Errorf("%w: big compact unsupported or truncated", ErrUnknownEnvelope)
		}
		var v uint64
		for i := n - 1; i >= 0; i-- {
			v = v<<8 | uint64(b[1+i])
		}
		return v, 1 + n, nil
	}
}

// DecodeSignedExtrinsic reads one length-prefixed signed extrinsic. Anything
// outside the form this reader knows is refused: the version byte must be
// 0x84 (signed, v4), the signer a MultiAddress::Id, the signature an Ed25519
// one, and the era mortal. The extra bytes are era, nonce and tip, in that
// order; the runtime's TxExtension adds no other bytes to the extrinsic.
func DecodeSignedExtrinsic(ext []byte) (SignedExtrinsic, error) {
	length, used, err := readCompact(ext)
	if err != nil {
		return SignedExtrinsic{}, err
	}
	body := ext[used:]
	if uint64(len(body)) != length {
		return SignedExtrinsic{}, fmt.Errorf("%w: length prefix %d, body %d", ErrUnknownEnvelope, length, len(body))
	}
	if len(body) < 1+1+32+1+64+2 {
		return SignedExtrinsic{}, fmt.Errorf("%w: too short", ErrUnknownEnvelope)
	}
	if body[0] != 0x84 {
		return SignedExtrinsic{}, fmt.Errorf("%w: version byte %#x", ErrUnknownEnvelope, body[0])
	}
	if body[1] != 0x00 {
		return SignedExtrinsic{}, fmt.Errorf("%w: signer is not MultiAddress::Id", ErrUnknownEnvelope)
	}
	var out SignedExtrinsic
	copy(out.Signer[:], body[2:34])
	// 0x00 is Ed25519, 0x01 is Sr25519 (same 64 bytes); 0x02 (ECDSA) is refused.
	if body[34] != 0x00 && body[34] != 0x01 {
		return SignedExtrinsic{}, fmt.Errorf("%w: signature type %#x", ErrUnknownEnvelope, body[34])
	}
	rest := body[99:]
	if rest[0] == 0x00 {
		return SignedExtrinsic{}, fmt.Errorf("%w: immortal era (CheckMortalEra refuses it)", ErrUnknownEnvelope)
	}
	out.Era = [2]byte{rest[0], rest[1]}
	rest = rest[2:]
	nonce, n, err := readCompact(rest)
	if err != nil {
		return SignedExtrinsic{}, err
	}
	out.Nonce = nonce
	rest = rest[n:]
	tip, n, err := readCompact(rest)
	if err != nil {
		return SignedExtrinsic{}, err
	}
	out.Tip = tip
	out.Call = rest[n:]
	if len(out.Call) < 2 {
		return SignedExtrinsic{}, fmt.Errorf("%w: call too short", ErrUnknownEnvelope)
	}
	return out, nil
}

// LeaseCompletion reads a request_completion call: it returns the lease it
// names, and whether the call is that call at all.
func LeaseCompletion(call []byte) (lease uint64, ok bool, err error) {
	if len(call) < 2 || call[0] != PalletLease || call[1] != CallRequestCompletion {
		return 0, false, nil
	}
	if len(call) != 2+8 {
		return 0, false, fmt.Errorf("%w: request_completion arguments are %d bytes, expected 8", ErrUnknownEnvelope, len(call)-2)
	}
	return binary.LittleEndian.Uint64(call[2:]), true, nil
}

// ScheduledResourceHash reads a schedule_workload call's first argument, the
// spec commitment the lease is matched by (ADR-039 Amendment 3, rule 1).
func ScheduledResourceHash(call []byte) (hash [32]byte, ok bool, err error) {
	if len(call) < 2 || call[0] != PalletScheduling || call[1] != CallScheduleWorkload {
		return hash, false, nil
	}
	if len(call) < 2+32 {
		return hash, false, fmt.Errorf("%w: schedule_workload truncated", ErrUnknownEnvelope)
	}
	copy(hash[:], call[2:34])
	return hash, true, nil
}

// WrapperUndecodable marks a signed extrinsic that does not decode.
// WrapperUnknownCall marks a signed call that is not the direct completion
// for this lease, from a pallet that carries calls. Both are handled as unknown
// wrappers (ADR-039 Amendment 3, rule 4 and D6): they never pass a lease and
// never fail one.
const (
	WrapperUndecodable = "undecodable"
	WrapperUnknownCall = "unknown-call"
)

// neverCarriesCall32_21 lists the pallet indexes of the spec 32 / tx 21 row
// whose calls never contain another call (security review, R2b). Only Sudo (2)
// and Governance (21) take a call, so they are not listed. Only this row has a
// list; other rows are refused by the block reader.
var neverCarriesCall32_21 = map[uint8]bool{0: true, 1: true, 3: true, 4: true, 5: true}

func init() {
	for i := uint8(10); i <= 20; i++ {
		neverCarriesCall32_21[i] = true
	}
}

// neverCarriesCall reports whether no call of a pallet can contain another call
// on a runtime with a block reader: the spec 32 list, plus the pallets added
// since whose calls take plain values, each from the spec it joins at: the mesh
// (22), bucket storage (23), the queue registry (24), the write epoch (25),
// the gateways (26) and the authorities (28).
func neverCarriesCall(spec uint32, pallet uint8) bool {
	return neverCarriesCall32_21[pallet] || (pallet == 22 && spec >= 37) || (pallet >= 23 && pallet <= 26 && spec >= 38) || (pallet == 28 && spec >= 49)
}

// isBare reports whether a raw extrinsic is a bare (unsigned) one: the length
// prefix matches the body and the version byte is exactly 0x04 or 0x05. Any
// other entry is not bare, and is then read as signed or undecodable.
func isBare(raw []byte) bool {
	length, used, err := readCompact(raw)
	if err != nil || uint64(len(raw)-used) != length || len(raw) == used {
		return false
	}
	v := raw[used]
	return v == 0x04 || v == 0x05
}

// blockReaderRow reports the rows whose block reader has the pallet list above:
// spec 32 and 33 with tx 21 (the list is the same; #720 changes no call).
func blockReaderRow(spec, tx uint32) bool {
	return (tx == 21 && (spec == 32 || spec == 33)) || (tx == 22 && (spec == 34 || spec == 35)) || (tx == 23 && spec == 36) || (tx == 24 && spec == 37) || (tx == 25 && spec == 38) || (tx == 26 && (spec == 39 || spec == 40 || spec == 41)) || (tx == 27 && (spec == 42 || spec == 43)) || (tx == 28 && spec == 44) || (tx == 29 && (spec == 45 || spec == 46 || spec == 47 || spec == 48)) || (tx == 30 && spec == 49) || (tx == 31 && spec == 50)
}

// ReadBlockFor turns a block's raw extrinsics into the reader's input for one
// lease and one consumer, on the spec 32 / tx 21 row (security review, R2b):
//  1. request_completion: parsed, the consumer and this lease = direct; parsed
//     but another lease or signer = left out; not parsed = unknown wrapper.
//  2. any other call from a listed pallet = left out.
//  3. everything else = unknown wrapper.
//
// Bare extrinsics (see isBare) are skipped; any other undecodable entry is an
// unknown wrapper.
func ReadBlockFor(spec, tx uint32, consumer Account, lease uint64, raw [][]byte) ([]Extrinsic, error) {
	if err := CheckRuntime(spec, tx); err != nil {
		return nil, err
	}
	if !blockReaderRow(spec, tx) {
		return nil, fmt.Errorf("%w: no block reader for spec %d tx %d", ErrUnknownRuntime, spec, tx)
	}
	var out []Extrinsic
	for _, ext := range raw {
		if isBare(ext) {
			continue
		}
		d, err := DecodeSignedExtrinsic(ext)
		if err != nil {
			out = append(out, Extrinsic{Wrapper: WrapperUndecodable})
			continue
		}
		if d.Call[0] == PalletLease && d.Call[1] == CallRequestCompletion {
			completed, ok, err := LeaseCompletion(d.Call)
			switch {
			case err != nil || !ok:
				out = append(out, Extrinsic{Signer: d.Signer, Wrapper: WrapperUnknownCall})
			case completed == lease && d.Signer == consumer:
				out = append(out, Extrinsic{Signer: d.Signer, Wrapper: WrapperNone, Outer: &Call{Name: CompletionCall, Lease: lease}})
			}
			continue
		}
		if neverCarriesCall(spec, d.Call[0]) {
			continue
		}
		out = append(out, Extrinsic{Signer: d.Signer, Wrapper: WrapperUnknownCall})
	}
	return out, nil
}

// ReadSchedules returns the signed schedule_workload calls in a block's raw
// extrinsics. A call whose version cannot be read is still returned, with
// Version 0, so it counts as a match and the scope is not verified (never skipped).
func ReadSchedules(spec, tx uint32, raw [][]byte) ([]ScheduleCall, error) {
	if err := CheckRuntime(spec, tx); err != nil {
		return nil, err
	}
	var out []ScheduleCall
	for _, ext := range raw {
		if isBare(ext) {
			continue
		}
		d, err := DecodeSignedExtrinsic(ext)
		if err != nil {
			continue
		}
		hash, ok, err := ScheduledResourceHash(d.Call)
		if err != nil || !ok {
			continue
		}
		version, err := ScheduleVersion(spec, d.Call)
		if err != nil {
			version = 0
		}
		out = append(out, ScheduleCall{Signer: d.Signer, Hash: hash, Version: version})
	}
	return out, nil
}
