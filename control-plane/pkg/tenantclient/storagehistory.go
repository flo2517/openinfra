package tenantclient

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/storagechallenge"
)

const (
	spanRangesItemName  = "SpanRanges"
	spansItemName       = "Spans"
	pruneSpansCallIndex = 9
	spanBytes           = 24
	// blockTime is the runtime's BLOCK_TIME_MS, for the date of a claim.
	blockTime = 3 * time.Second
)

// HistoryDeposit is what a wallet has held for the size history of what one
// node kept for it (ADR-080). The chain keeps each change of size for as long
// as a day it applies to is kept; after that it can be pruned, which returns
// its deposit to the wallet.
type HistoryDeposit struct {
	// Held is all that is held for this node's history, in units.
	Held uint64
	// Due is the part that can be claimed now.
	Due uint64
	// InForce is the part for the list still in force: it can be claimed only
	// after that list changes or ends.
	InForce uint64
	// NextIn is how long until more can be claimed, if Held is above Due and
	// InForce.
	NextIn time.Duration
	// KeptDays is how many days a change of size is kept, the chain's.
	KeptDays uint64
}

type span struct {
	from, leaves, deposit uint64
}

// historyDeposit applies pallet-storage's prune_spans rule to the spans of one
// pair, oldest first, at block.
func historyDeposit(spans []span, block, roundLength, keptDays uint64) HistoryDeposit {
	const perDay = storagechallenge.DayRounds / storagechallenge.WindowRounds
	out := HistoryDeposit{KeptDays: keptDays}
	today := block / roundLength / storagechallenge.DayRounds
	keptFrom := (today - min(today, keptDays)) * perDay
	next := uint64(0)
	for i, s := range spans {
		out.Held += s.deposit
		var endedAt uint64
		switch {
		case i+1 < len(spans):
			endedAt = spans[i+1].from
		case s.leaves == 0:
			endedAt = s.from
		default:
			out.InForce += s.deposit
			continue
		}
		if endedAt <= keptFrom {
			out.Due += s.deposit
			continue
		}
		due := ((endedAt+perDay-1)/perDay + keptDays) * storagechallenge.DayRounds * roundLength
		if s.deposit > 0 && (next == 0 || due < next) {
			next = due
		}
	}
	if next > block {
		out.NextIn = time.Duration(next-block) * blockTime
	}
	return out
}

// HistoryNodes are the nodes this wallet still has a size history with.
func (c *Client) HistoryNodes(ctx context.Context) ([][32]byte, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return nil, err
	}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return nil, err
	}
	prefix := append(blockchainbridge.Twox128([]byte(storagePalletName)),
		blockchainbridge.Twox128([]byte(spanRangesItemName))...)
	keys, err := c.rpc.KeysWithPrefix(ctx, "0x"+hex.EncodeToString(prefix), head)
	if err != nil {
		return nil, err
	}
	var nodes [][32]byte
	for _, key := range keys {
		// blake2_128(node), the node, blake2_128(tenant), the tenant.
		if len(key) != len(prefix)+2*(16+32) {
			return nil, errors.New("tenantclient: a history key of an unexpected length")
		}
		if [32]byte(key[len(key)-32:]) == c.account {
			nodes = append(nodes, [32]byte(key[len(prefix)+16:]))
		}
	}
	return nodes, nil
}

// HistoryDeposit reads, at the finalized head, what is held for the history
// with node.
func (c *Client) HistoryDeposit(ctx context.Context, node [32]byte) (HistoryDeposit, error) {
	var none HistoryDeposit
	if err := c.EnsureVersion(ctx); err != nil {
		return none, err
	}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return none, err
	}
	value, found, err := c.rpc.Storage(ctx,
		blockchainbridge.DoubleMapStorageKey(storagePalletName, spanRangesItemName, node[:], c.account[:]), head)
	if err != nil || !found {
		return none, err
	}
	if len(value) != 8 {
		return none, fmt.Errorf("tenantclient: a history range of %d bytes does not decode", len(value))
	}
	first, last := binary.LittleEndian.Uint32(value), binary.LittleEndian.Uint32(value[4:])
	// The chain drops old entries as new ones come, so a range stays short.
	if last < first || last-first > maxSpansRead {
		return none, errors.New("tenantclient: a history range that is too long to read")
	}
	prefix := append(blockchainbridge.Twox128([]byte(storagePalletName)),
		blockchainbridge.Twox128([]byte(spansItemName))...)
	prefix = append(prefix, blockchainbridge.Blake2128Concat(node[:])...)
	prefix = append(prefix, blockchainbridge.Blake2128Concat(c.account[:])...)
	var spans []span
	for index := first; index < last; index++ {
		key := append(prefix[:len(prefix):len(prefix)],
			blockchainbridge.Twox64Concat(binary.LittleEndian.AppendUint32(nil, index))...)
		value, found, err := c.rpc.Storage(ctx, "0x"+hex.EncodeToString(key), head)
		if err != nil {
			return none, err
		}
		if !found || len(value) != spanBytes {
			return none, errors.New("tenantclient: a history entry is missing or does not decode")
		}
		spans = append(spans, span{
			from:    binary.LittleEndian.Uint64(value),
			leaves:  binary.LittleEndian.Uint64(value[8:]),
			deposit: binary.LittleEndian.Uint64(value[16:]),
		})
	}
	block, roundLength, err := c.blockAndRoundLength(ctx, head)
	if err != nil {
		return none, err
	}
	keptDays, err := c.rpc.IntegerConstant(ctx, storagePalletName, "RetentionDays")
	if err != nil {
		return none, err
	}
	return historyDeposit(spans, block, roundLength, keptDays), nil
}

func (c *Client) blockAndRoundLength(ctx context.Context, head string) (block, roundLength uint64, err error) {
	header, err := c.rpc.HeaderAt(ctx, head)
	if err != nil {
		return 0, 0, err
	}
	block, err = strconv.ParseUint(strings.TrimPrefix(header.Number, "0x"), 16, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("tenantclient: the block number %q: %w", header.Number, err)
	}
	roundLength, err = c.rpc.NetworkValidatorRoundLength(ctx)
	return block, roundLength, err
}

// WindowReached says whether the finalized chain is in window or past it: an
// ended commitment can be cleared from the window it ends at.
func (c *Client) WindowReached(ctx context.Context, window uint64) (bool, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return false, err
	}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return false, err
	}
	block, roundLength, err := c.blockAndRoundLength(ctx, head)
	if err != nil {
		return false, err
	}
	return block/roundLength/storagechallenge.WindowRounds >= window, nil
}

// maxSpansRead bounds the entries read for one node.
const maxSpansRead = 4096

// ClaimHistory returns to this wallet what is due of the history with node, and
// waits for the finalized chain to show it. It returns what came back and what
// the chain still holds.
func (c *Client) ClaimHistory(ctx context.Context, node [32]byte, wait time.Duration) (uint64, HistoryDeposit, error) {
	state, err := c.HistoryDeposit(ctx, node)
	if err != nil {
		return 0, state, err
	}
	var back uint64
	for state.Due > 0 {
		before := state
		err := c.submitAndWait(ctx, c.pairCall(pruneSpansCallIndex, node), wait, func(ctx context.Context) (bool, error) {
			now, err := c.HistoryDeposit(ctx, node)
			if err != nil || now.Held >= before.Held {
				return false, err
			}
			state = now
			return true, nil
		})
		if err != nil {
			return back, state, err
		}
		back += before.Held - state.Held
	}
	return back, state, nil
}
