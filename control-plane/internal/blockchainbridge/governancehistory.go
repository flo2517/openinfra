package blockchainbridge

// The live governance proposals and the results of the ended ones (ADR-049
// Amendment 7), read from finalized storage. A proposal leaves
// Governance::Proposals when it ends; Governance::EndedProposals keeps its
// result, for the last approved ones and the last never approved ones apart.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// GovernanceOutcome says how a proposal ended.
type GovernanceOutcome string

const (
	// GovernanceExecuted: the call ran and succeeded.
	GovernanceExecuted GovernanceOutcome = "executed"
	// GovernanceFailed: the call ran and returned an error; it changed nothing.
	GovernanceFailed GovernanceOutcome = "failed"
	// GovernanceExpired: too few approvals in time, or approved and never
	// executed (EndedGovernanceProposal.Approved tells them apart).
	GovernanceExpired GovernanceOutcome = "expired"
	// GovernanceOutdated: the runtime was upgraded first.
	GovernanceOutdated GovernanceOutcome = "outdated"
)

// EndedGovernanceProposal mirrors pallet_governance::EndedProposal.
type EndedGovernanceProposal struct {
	ID        uint32
	CallIndex [2]byte
	CallHash  [32]byte
	// Approved is true when two thirds had approved it, whatever came next.
	Approved bool
	Outcome  GovernanceOutcome
	// AsRoot is set for an executed or failed call that ran as Root.
	AsRoot bool
	// Error names the failure of a failed call.
	Error      string
	Approvals  uint32
	Rejections uint32
	CreatedAt  uint32
	EndedAt    uint32
}

// GovernanceStage is where a live proposal stands at the block it was read.
type GovernanceStage string

const (
	GovernanceVoting GovernanceStage = "voting"
	// GovernanceTimelocked: approved, not executable yet.
	GovernanceTimelocked GovernanceStage = "timelocked"
	GovernanceExecutable GovernanceStage = "executable"
	// GovernanceClosed: its window passed; anyone may remove it.
	GovernanceClosed GovernanceStage = "closed"
	// GovernanceStale: made for an earlier runtime; anyone may remove it.
	GovernanceStale GovernanceStage = "outdated"
)

// LiveGovernanceProposal is a proposal that has not ended.
type LiveGovernanceProposal struct {
	ID uint32
	GovernanceProposal
	Stage GovernanceStage
	// VotingEndsAt is the first block that takes no more votes.
	VotingEndsAt uint32
}

// GovernanceHistory is pallet-governance's proposals at one finalized block,
// newest first.
type GovernanceHistory struct {
	Block uint32
	// SpecVersion is the runtime spec the history was read on. Call names
	// depend on it (CallNameAt).
	SpecVersion uint32
	Live        []LiveGovernanceProposal
	Ended       []EndedGovernanceProposal
	// EndedTotal counts every proposal that ended since the runtime keeps
	// results; the chain dropped the oldest when it is above len(Ended).
	EndedTotal uint64
}

// governanceReadBatch is how many proposals one JSON-RPC batch reads: a live
// one holds up to 4 KiB of call and 256 votes.
const governanceReadBatch = 16

// GovernanceHistorySpec is the first runtime spec that keeps the results of
// ended proposals (ADR-049 Amendment 7).
const GovernanceHistorySpec = 41

// ErrGovernanceHistoryNotKept is returned when the chain runs a runtime from
// before the result archive. The caller must not show an empty ended list then.
var ErrGovernanceHistoryNotKept = errors.New("governance history is not kept by this runtime version")

// FinalizedGovernanceHistory reads the live and the ended proposals at one
// finalized head. A record that does not decode is an error: a history with a
// silent gap would not be one.
func (c *RPCClient) FinalizedGovernanceHistory(ctx context.Context) (GovernanceHistory, error) {
	var history GovernanceHistory
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return history, err
	}
	// The result archive (ADR-049 Amendment 7) is part of runtime
	// GovernanceHistorySpec and later. An older runtime has no archive, so
	// an empty list there would read as "nothing ended", which is false.
	version, err := c.RuntimeVersionAt(ctx, head)
	if err != nil {
		return history, err
	}
	if version.SpecVersion < GovernanceHistorySpec {
		return history, ErrGovernanceHistoryNotKept
	}
	history.SpecVersion = uint32(version.SpecVersion)
	header, err := c.HeaderAt(ctx, head)
	if err != nil {
		return history, err
	}
	block, err := strconv.ParseUint(strings.TrimPrefix(header.Number, "0x"), 16, 32)
	if err != nil {
		return history, fmt.Errorf("finalized block number: %w", err)
	}
	history.Block = uint32(block)
	votingPeriod, err := c.runtimeConstant(ctx, "Governance", "VotingPeriod")
	if err != nil {
		return history, err
	}
	runtimeSince, upgraded, err := c.governanceU32(ctx, "0x"+hex.EncodeToString(governanceItemPrefix("RuntimeSince")), head)
	if err != nil {
		return history, err
	}

	err = c.eachGovernanceEntry(ctx, "Proposals", 4, head, func(key, value []byte) error {
		id := binary.LittleEndian.Uint32(key)
		proposal, err := decodeGovernanceProposal(value)
		if err != nil {
			return fmt.Errorf("decode Governance.Proposals[%d]: %w", id, err)
		}
		live := LiveGovernanceProposal{ID: id, GovernanceProposal: proposal}
		live.VotingEndsAt = uint32(min(uint64(proposal.CreatedAt)+votingPeriod, math.MaxUint32))
		stale := upgraded && proposal.CreatedAt <= runtimeSince
		live.Stage = governanceStage(live, stale, history.Block)
		history.Live = append(history.Live, live)
		return nil
	})
	if err != nil {
		return history, err
	}
	err = c.eachGovernanceEntry(ctx, "EndedProposals", 5, head, func(key, value []byte) error {
		ended, err := decodeEndedGovernanceProposal(value, errorNamer(history.SpecVersion))
		if err != nil {
			return fmt.Errorf("decode Governance.EndedProposals[%x]: %w", key, err)
		}
		ended.Approved = key[0] == 1
		history.Ended = append(history.Ended, ended)
		return nil
	})
	if err != nil {
		return history, err
	}
	for _, half := range []byte{0, 1} {
		count, _, err := c.governanceU32(ctx, MapStorageKey("Governance", "EndedProposalCount", []byte{half}), head)
		if err != nil {
			return history, err
		}
		history.EndedTotal += uint64(count)
	}

	slices.SortFunc(history.Live, func(a, b LiveGovernanceProposal) int { return cmp.Compare(b.ID, a.ID) })
	slices.SortFunc(history.Ended, func(a, b EndedGovernanceProposal) int {
		return cmp.Or(cmp.Compare(b.EndedAt, a.EndedAt), cmp.Compare(b.ID, a.ID))
	})
	return history, nil
}

// governanceStage applies the pallet's own bounds for a call in the block
// after `block`, the next one that can include it.
func governanceStage(p LiveGovernanceProposal, stale bool, block uint32) GovernanceStage {
	next := uint64(block) + 1
	switch {
	case stale:
		return GovernanceStale
	case !p.Approved && next < uint64(p.VotingEndsAt):
		return GovernanceVoting
	case !p.Approved || next >= uint64(p.ExpiresAt):
		return GovernanceClosed
	case next < uint64(p.ExecutableAt):
		return GovernanceTimelocked
	}
	return GovernanceExecutable
}

func governanceItemPrefix(item string) []byte {
	return append(twox128([]byte("Governance")), twox128([]byte(item))...)
}

// governanceU32 reads a u32; found is false when the entry is absent.
func (c *RPCClient) governanceU32(ctx context.Context, key, blockHash string) (uint32, bool, error) {
	value, found, err := c.Storage(ctx, key, blockHash)
	if err != nil || !found {
		return 0, false, err
	}
	if len(value) != 4 {
		return 0, false, fmt.Errorf("governance entry is %d bytes, want 4 (a u32)", len(value))
	}
	return binary.LittleEndian.Uint32(value), true, nil
}

// eachGovernanceEntry calls visit with the SCALE key and the value of every
// entry of a Blake2_128Concat map of pallet-governance.
func (c *RPCClient) eachGovernanceEntry(ctx context.Context, item string, keySize int, blockHash string, visit func(key, value []byte) error) error {
	prefix := governanceItemPrefix(item)
	keys, err := c.KeysWithPrefix(ctx, "0x"+hex.EncodeToString(prefix), blockHash)
	if err != nil {
		return fmt.Errorf("list Governance.%s: %w", item, err)
	}
	for batch := range slices.Chunk(keys, governanceReadBatch) {
		encoded := make([]string, len(batch))
		for i, key := range batch {
			// prefix(32) ++ blake2_128(key)(16) ++ key.
			if len(key) != 48+keySize || !bytes.Equal(key[:32], prefix) {
				return fmt.Errorf("Governance.%s key %x has an unexpected shape", item, key)
			}
			encoded[i] = "0x" + hex.EncodeToString(key)
		}
		values, err := c.batchStorage(ctx, encoded, blockHash)
		if err != nil {
			return fmt.Errorf("read Governance.%s: %w", item, err)
		}
		for i, value := range values {
			if value == nil {
				return fmt.Errorf("Governance.%s lists key %x and has no value for it", item, batch[i])
			}
			if err := visit(batch[i][48:], value); err != nil {
				return err
			}
		}
	}
	return nil
}

// decodeEndedGovernanceProposal decodes EndedProposal<u32, H256>:
// proposal_id(u32) ++ call_index([u8; 2]) ++ call_hash(32) ++ outcome ++
// approvals(u32) ++ rejections(u32) ++ created_at(u32) ++ ended_at(u32), and
// refuses trailing bytes. The outcome is 0 = Executed{as_root bool} |
// 1 = Failed{as_root bool, DispatchError} | 2 = Expired | 3 = Outdated.
// Module error names are chosen by namer (see errorNamer).
func decodeEndedGovernanceProposal(data []byte, namer func(pallet, code byte) string) (EndedGovernanceProposal, error) {
	var p EndedGovernanceProposal
	if len(data) < 39 {
		return p, errors.New("ended proposal record is truncated")
	}
	p.ID = binary.LittleEndian.Uint32(data)
	copy(p.CallIndex[:], data[4:])
	copy(p.CallHash[:], data[6:])
	outcome, rest := data[38], data[39:]
	switch outcome {
	case 0, 1:
		if len(rest) == 0 || rest[0] > 1 {
			return p, errors.New("ended proposal has no valid as_root flag")
		}
		p.AsRoot = rest[0] == 1
		rest = rest[1:]
		p.Outcome = GovernanceExecuted
		if outcome == 1 {
			p.Outcome = GovernanceFailed
			reason, size, err := decodeDispatchErrorWith(rest, namer)
			if err != nil {
				return p, err
			}
			p.Error = reason
			rest = rest[size:]
		}
	case 2:
		p.Outcome = GovernanceExpired
	case 3:
		p.Outcome = GovernanceOutdated
	default:
		return p, fmt.Errorf("ended proposal has unknown outcome %d", outcome)
	}
	if len(rest) != 16 {
		return p, fmt.Errorf("ended proposal has %d bytes after its outcome, want 16", len(rest))
	}
	p.Approvals = binary.LittleEndian.Uint32(rest)
	p.Rejections = binary.LittleEndian.Uint32(rest[4:])
	p.CreatedAt = binary.LittleEndian.Uint32(rest[8:])
	p.EndedAt = binary.LittleEndian.Uint32(rest[12:])
	return p, nil
}

// tokenErrorNames and the two below are the variants, in order, of
// sp_runtime's TokenError, ArithmeticError and TransactionalError.
var (
	tokenErrorNames = []string{
		"FundsUnavailable", "OnlyProvider", "BelowMinimum", "CannotCreate", "UnknownAsset",
		"Frozen", "Unsupported", "CannotCreateHold", "NotExpendable", "Blocked",
	}
	arithmeticErrorNames    = []string{"Underflow", "Overflow", "DivisionByZero"}
	transactionalErrorNames = []string{"LimitReached", "NoLayer"}
)

// decodeDispatchError names a SCALE DispatchError and returns its size. A
// module error is the pallet index and four bytes, of which the first is the
// error's index.
func decodeDispatchError(data []byte) (string, int, error) {
	return decodeDispatchErrorWith(data, errorNameAt42)
}

// decodeDispatchErrorWith is decodeDispatchError with module errors named by
// namer.
func decodeDispatchErrorWith(data []byte, namer func(pallet, code byte) string) (string, int, error) {
	if len(data) == 0 || int(data[0]) >= len(dispatchErrorNames) {
		return "", 0, errors.New("unknown dispatch error")
	}
	name := dispatchErrorNames[data[0]]
	var inner []string
	switch name {
	case "Module":
		if len(data) < 6 {
			return "", 0, errors.New("module error is truncated")
		}
		return namer(data[1], data[2]), 6, nil
	case "Token":
		inner = tokenErrorNames
	case "Arithmetic":
		inner = arithmeticErrorNames
	case "Transactional":
		inner = transactionalErrorNames
	case "Trie":
	default:
		return name, 1, nil
	}
	if len(data) < 2 {
		return "", 0, fmt.Errorf("%s error is truncated", name)
	}
	if int(data[1]) < len(inner) {
		return name + "." + inner[data[1]], 2, nil
	}
	return fmt.Sprintf("%s error %d", name, data[1]), 2, nil
}
