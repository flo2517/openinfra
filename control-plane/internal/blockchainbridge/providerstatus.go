package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ProviderRegistry::ProviderStatus, in the pallet's variant order.
const (
	ProviderStatusRegistered uint8 = 0
	ProviderStatusVerified   uint8 = 1
	ProviderStatusActive     uint8 = 2
	ProviderStatusSuspended  uint8 = 3
	ProviderStatusRemoved    uint8 = 4
)

// errInvalidProviderRecord is the refusal for a Providers value whose identity
// fields do not name the account it was read for. The existing readers use the
// same text, so it stays identical.
var errInvalidProviderRecord = errors.New("provider registry returned an invalid identity record")

// decodeProviderRecord reads a finalized ProviderRegistry::Providers value for
// account: owner (32 bytes) || public_key (32 bytes) || status (1 byte). The
// owner must be the account and the public key the one that acts for it (KS3):
// the account itself until it rotates, then current, the Keys::CurrentKey value
// (ADR-049 Amendment 6; nil when there is none). Every reader of this record
// uses this function.
func decodeProviderRecord(account [32]byte, current, value []byte) (LiveProvider, error) {
	provider := LiveProvider{Key: account}
	if current != nil {
		if len(current) != len(provider.Key) {
			return LiveProvider{}, errInvalidProviderRecord
		}
		copy(provider.Key[:], current)
	}
	if len(value) != 65 || !bytes.Equal(value[:32], account[:]) || !bytes.Equal(value[32:64], provider.Key[:]) {
		return LiveProvider{}, errInvalidProviderRecord
	}
	provider.Status = value[64]
	return provider, nil
}

// currentKeyFor reads Keys::CurrentKey[account] at blockHash when the record
// names another key than the account, and nothing otherwise: only a rotated
// account's record does (ADR-049 Amendment 6).
func currentKeyFor(ctx context.Context, rpc *RPCClient, account [32]byte, value []byte, blockHash string) ([]byte, error) {
	if len(value) != 65 || bytes.Equal(value[32:64], account[:]) {
		return nil, nil
	}
	current, found, err := rpc.Storage(ctx, currentKeyStorageKey(account), blockHash)
	if err != nil || !found {
		return nil, err
	}
	return current, nil
}

// LiveProvider is what a finalized read says about a registered provider.
type LiveProvider struct {
	Status uint8
	// Key is the key the provider signs with: its account until it rotates.
	Key [32]byte
	// Rotations is the counter of Key: how many times the account has changed its key. It is read at the same
	// finalized head as Key and Status. Zero before the first change.
	Rotations uint64
}

// currentKeyStorageKey is Keys::CurrentKey[account].
func currentKeyStorageKey(account [32]byte) string {
	return mapStorageKey("Keys", "CurrentKey", account)
}

// providerListBatch is how many Providers records one JSON-RPC batch reads.
const providerListBatch = 64

// providerListTimeout bounds one whole list read (KS6).
const providerListTimeout = 30 * time.Second

// liveProvidersFromValues keeps the Verified and Active providers among
// accounts. values[i] is the finalized Providers value for accounts[i], nil
// when there is none, and currents[i] its Keys::CurrentKey. A record that fails the identity check (KS3) is skipped
// and counted, not returned as an error: one bad record must not stop the
// read (KS5).
func liveProvidersFromValues(accounts [][32]byte, currents, values [][]byte) (map[[32]byte]LiveProvider, int) {
	live := map[[32]byte]LiveProvider{}
	skipped := 0
	for i, account := range accounts {
		if values[i] == nil {
			continue
		}
		provider, err := decodeProviderRecord(account, currents[i], values[i])
		if err != nil {
			skipped++
			continue
		}
		if provider.Status == ProviderStatusVerified || provider.Status == ProviderStatusActive {
			live[account] = provider
		}
	}
	return live, skipped
}

// decodeRotations reads Keys::Rotations: a u32 little-endian, and no value is 0. Any other length is an error.
func decodeRotations(value []byte) (uint64, error) {
	if value == nil {
		return 0, nil
	}
	if len(value) != 4 {
		return 0, fmt.Errorf("Keys.Rotations is %d bytes, want 4", len(value))
	}
	return uint64(binary.LittleEndian.Uint32(value)), nil
}

// FinalizedLiveProviders returns the Verified and Active providers at the
// finalized head, keyed by account, and how many records it skipped. A key
// that does not decode is skipped and counted inside FinalizedProviderAccountsCounted (#718). It reads
// the Providers values in JSON-RPC batches of providerListBatch, so one read
// costs a few round trips, not one per registered provider (KS6). The whole
// read is bounded by providerListTimeout.
// LiveList is the live provider list read at one finalized head, with that head's number: a reader keeps
// the list only while its head does not go back.
type LiveList struct {
	Head    uint64
	Live    map[[32]byte]LiveProvider
	Skipped int
}

// FinalizedLiveProviders returns the live list of FinalizedLiveList without its head number.
func (c *RPCClient) FinalizedLiveProviders(ctx context.Context) (map[[32]byte]LiveProvider, int, error) {
	list, err := c.FinalizedLiveList(ctx)
	if err != nil {
		return nil, 0, err
	}
	return list.Live, list.Skipped, nil
}

// headNumber is the block number of the finalized head hash.
func (c *RPCClient) headNumber(ctx context.Context, hash string) (uint64, error) {
	header, err := c.HeaderAt(ctx, hash)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(header.Number, "0x"), 16, 64)
	if err != nil {
		return 0, fmt.Errorf("header number %q: %w", header.Number, err)
	}
	return n, nil
}

func (c *RPCClient) FinalizedLiveList(ctx context.Context) (LiveList, error) {
	ctx, cancel := context.WithTimeout(ctx, providerListTimeout)
	defer cancel()
	accounts, skippedKeys, err := c.FinalizedProviderAccountsCounted(ctx)
	if err != nil {
		return LiveList{}, err
	}
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return LiveList{}, err
	}
	number, err := c.headNumber(ctx, head)
	if err != nil {
		return LiveList{}, err
	}
	live := map[[32]byte]LiveProvider{}
	skipped := skippedKeys
	for start := 0; start < len(accounts); start += providerListBatch {
		end := start + providerListBatch
		if end > len(accounts) {
			end = len(accounts)
		}
		chunk := accounts[start:end]
		keys := make([]string, len(chunk))
		currentKeys := make([]string, len(chunk))
		for i, account := range chunk {
			keys[i] = providerStorageKey(account)
			currentKeys[i] = currentKeyStorageKey(account)
		}
		values, err := c.batchStorage(ctx, keys, head)
		if err != nil {
			return LiveList{}, err
		}
		currents, err := c.batchStorage(ctx, currentKeys, head)
		if err != nil {
			return LiveList{}, err
		}
		batchLive, batchSkipped := liveProvidersFromValues(chunk, currents, values)
		// The counters of the live accounts, from the same head, in one batch.
		liveAccounts := make([][32]byte, 0, len(batchLive))
		rotationKeys := make([]string, 0, len(batchLive))
		for _, account := range chunk {
			if _, ok := batchLive[account]; ok {
				liveAccounts = append(liveAccounts, account)
				rotationKeys = append(rotationKeys, mapStorageKey("Keys", "Rotations", account))
			}
		}
		if len(rotationKeys) > 0 {
			counters, err := c.batchStorage(ctx, rotationKeys, head)
			if err != nil {
				return LiveList{}, err
			}
			for i, account := range liveAccounts {
				n, err := decodeRotations(counters[i])
				if err != nil {
					return LiveList{}, fmt.Errorf("provider %x: %w", account[:4], err)
				}
				provider := batchLive[account]
				provider.Rotations = n
				batchLive[account] = provider
			}
		}
		for account, provider := range batchLive {
			live[account] = provider
		}
		skipped += batchSkipped
	}
	return LiveList{Head: number, Live: live, Skipped: skipped}, nil
}

// batchStorage reads keys at blockHash in one JSON-RPC batch of state_getStorage
// calls. Each result is nil when the key has no value. Only the method already
// used by Storage is sent.
func (c *RPCClient) batchStorage(ctx context.Context, keys []string, blockHash string) ([][]byte, error) {
	type request struct {
		JSONRPC string `json:"jsonrpc"`
		ID      uint64 `json:"id"`
		Method  string `json:"method"`
		Params  []any  `json:"params"`
	}
	base := c.nextID.Add(uint64(len(keys))) - uint64(len(keys))
	batch := make([]request, len(keys))
	for i, key := range keys {
		batch[i] = request{JSONRPC: "2.0", ID: base + uint64(i) + 1, Method: "state_getStorage", Params: []any{key, blockHash}}
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		return nil, fmt.Errorf("encode Substrate RPC batch: %w", err)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create Substrate RPC batch request: %w", err)
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(httpRequest)
	if err != nil {
		return nil, fmt.Errorf("call Substrate RPC batch: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxRPCResponseBytes))
		return nil, fmt.Errorf("call Substrate RPC batch: unexpected HTTP status %s", response.Status)
	}
	var envelopes []struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      uint64          `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *RPCError       `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxRPCResponseBytes+1)).Decode(&envelopes); err != nil {
		return nil, fmt.Errorf("decode Substrate RPC batch response: %w", err)
	}
	if len(envelopes) != len(keys) {
		return nil, errors.New("Substrate RPC batch response has the wrong number of entries")
	}
	byID := make(map[uint64]int, len(keys))
	for i := range batch {
		byID[batch[i].ID] = i
	}
	values := make([][]byte, len(keys))
	for _, envelope := range envelopes {
		index, ok := byID[envelope.ID]
		if !ok || envelope.JSONRPC != "2.0" {
			return nil, errors.New("invalid Substrate RPC batch response envelope")
		}
		if envelope.Error != nil {
			return nil, envelope.Error
		}
		var value *string
		if err := json.Unmarshal(envelope.Result, &value); err != nil {
			return nil, fmt.Errorf("decode Substrate storage batch result: %w", err)
		}
		if value == nil {
			continue
		}
		decoded, err := decodeHex(*value)
		if err != nil {
			return nil, fmt.Errorf("decode Substrate storage value: %w", err)
		}
		values[index] = decoded
	}
	return values, nil
}
