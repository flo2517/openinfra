package queueregistry

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OneOfOne/xxhash"
	"golang.org/x/crypto/blake2b"
)

// DefaultPallet is the name the runtime gives the queue-registry pallet in
// construct_runtime. The reader takes it as a parameter, so a runtime that
// names the pallet differently is read by setting it.
const DefaultPallet = "QueueRegistry"

// recordLen is the SCALE length of a QueueRecord: commitment (32),
// version (u32 little-endian), retired (one byte, 0 or 1).
const recordLen = 32 + 4 + 1

// twox128 is the Substrate storage hash for pallet and item names.
func twox128(b []byte) []byte {
	out := make([]byte, 16)
	binary.LittleEndian.PutUint64(out[0:8], xxhash.Checksum64S(b, 0))
	binary.LittleEndian.PutUint64(out[8:16], xxhash.Checksum64S(b, 1))
	return out
}

// blake2b128 is the Blake2_128 hasher used by the Queues map.
func blake2b128(b []byte) []byte {
	h, _ := blake2b.New(16, nil)
	h.Write(b)
	return h.Sum(nil)
}

// StorageKey is the key of Queues[owner][queueIDHash] in the given pallet:
// twox128(pallet) ++ twox128("Queues"), then blake2_128(k) ++ k for each key.
func StorageKey(pallet string, owner, queueIDHash [32]byte) []byte {
	var out []byte
	out = append(out, twox128([]byte(pallet))...)
	out = append(out, twox128([]byte("Queues"))...)
	out = append(out, blake2b128(owner[:])...)
	out = append(out, owner[:]...)
	out = append(out, blake2b128(queueIDHash[:])...)
	return append(out, queueIDHash[:]...)
}

// DecodeRecord decodes a SCALE-encoded QueueRecord. Any other length, or a
// retired flag that is not 0 or 1, is an error.
func DecodeRecord(raw []byte) (Record, error) {
	if len(raw) != recordLen {
		return Record{}, fmt.Errorf("queue record is %d bytes, want %d", len(raw), recordLen)
	}
	var r Record
	r.Found = true
	copy(r.Commitment[:], raw[0:32])
	r.Version = binary.LittleEndian.Uint32(raw[32:36])
	switch raw[36] {
	case 0:
	case 1:
		r.Retired = true
	default:
		return Record{}, errors.New("queue record: retired flag is not a bool")
	}
	return r, nil
}

// RPC is the chain's JSON-RPC call. The result is the raw JSON result.
type RPC interface {
	Call(method string, params ...any) (json.RawMessage, error)
}

// HTTPRPC calls a Substrate node's JSON-RPC over HTTP.
type HTTPRPC struct {
	URL    string
	Client *http.Client
	nextID int
}

// NewHTTPRPC returns a client for the node at url, with a timeout.
func NewHTTPRPC(url string) *HTTPRPC {
	return &HTTPRPC{URL: url, Client: &http.Client{Timeout: 10 * time.Second}}
}

func (c *HTTPRPC) Call(method string, params ...any) (json.RawMessage, error) {
	c.nextID++
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	resp, err := c.Client.Post(c.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("rpc %s: answer does not parse: %w", method, err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("rpc %s: %s", method, out.Error.Message)
	}
	return out.Result, nil
}

// ChainReader reads the queue registry at the finalized head. It implements
// Chain: every read is at the finalized block, and any failure is an error the
// caller refuses on.
type ChainReader struct {
	RPC    RPC
	Pallet string
}

// NewChainReader reads the given pallet over rpc. An empty pallet means DefaultPallet.
func NewChainReader(rpc RPC, pallet string) *ChainReader {
	if pallet == "" {
		pallet = DefaultPallet
	}
	return &ChainReader{RPC: rpc, Pallet: pallet}
}

// finalized returns the finalized block hash and its number.
func (c *ChainReader) finalized() (string, uint64, error) {
	rawHash, err := c.RPC.Call("chain_getFinalizedHead")
	if err != nil {
		return "", 0, err
	}
	var hash string
	if err := json.Unmarshal(rawHash, &hash); err != nil || hash == "" {
		return "", 0, errors.New("chain_getFinalizedHead: no hash")
	}
	rawHeader, err := c.RPC.Call("chain_getHeader", hash)
	if err != nil {
		return "", 0, err
	}
	var header struct {
		Number string `json:"number"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return "", 0, fmt.Errorf("chain_getHeader: %w", err)
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(header.Number, "0x"), 16, 64)
	if err != nil {
		return "", 0, fmt.Errorf("chain_getHeader: bad number %q", header.Number)
	}
	return hash, n, nil
}

// FinalizedHeight returns the finalized block number.
func (c *ChainReader) FinalizedHeight() (uint64, error) {
	_, n, err := c.finalized()
	return n, err
}

// Queue reads the record of an owner's queue id hash at the finalized block. A missing
// entry is Found false, not an error; a read or decode failure is an error.
func (c *ChainReader) Queue(owner, queueIDHash [32]byte) (Record, error) {
	hash, _, err := c.finalized()
	if err != nil {
		return Record{}, err
	}
	key := "0x" + hex.EncodeToString(StorageKey(c.Pallet, owner, queueIDHash))
	raw, err := c.RPC.Call("state_getStorage", key, hash)
	if err != nil {
		return Record{}, err
	}
	if string(raw) == "null" {
		return Record{}, nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return Record{}, fmt.Errorf("state_getStorage: %w", err)
	}
	b, err := hex.DecodeString(strings.TrimPrefix(v, "0x"))
	if err != nil {
		return Record{}, fmt.Errorf("state_getStorage: bad hex")
	}
	return DecodeRecord(b)
}

// StorageAtFinalized reads a raw storage key at the finalized block. The
// second result is false when the key holds nothing. Any failure is an error.
func (c *ChainReader) StorageAtFinalized(key string) ([]byte, bool, error) {
	hash, _, err := c.finalized()
	if err != nil {
		return nil, false, err
	}
	raw, err := c.RPC.Call("state_getStorage", key, hash)
	if err != nil {
		return nil, false, err
	}
	if string(raw) == "null" {
		return nil, false, nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, false, fmt.Errorf("state_getStorage: %w", err)
	}
	b, err := hex.DecodeString(strings.TrimPrefix(v, "0x"))
	if err != nil {
		return nil, false, errors.New("state_getStorage: bad hex")
	}
	return b, true, nil
}
