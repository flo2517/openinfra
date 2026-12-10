package blockchainbridge

// Issue #318's test surface for AnnounceOfferFor's confirmation
// read-back: transaction-pool acceptance is NOT inclusion. The cases are
// the landing, the never-landed (a dispatch that reverts on-chain -- the
// exact failure the issue reports: the pre-#318 bridge treated the pool's
// ack as success and re-announced a reverted offer every tick forever),
// the landed-different, the read-back RPC failure (unknown is never
// confused with absent), the pool rejection, the pallet's
// attribute-preserving replacement semantics, and the caller's
// cancellation (a shutdown is not "the chain never landed it"). The fake
// chain follows the schedulingTestChain httptest discipline: stateful
// Offers storage, submissions recorded, the extrinsic decoded back out of
// its signed envelope.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

var (
	announceTestGenesisHash = "0x" + strings.Repeat("11", 32)
	announceTestHeadHash    = "0x" + strings.Repeat("22", 32)
)

// announceTestChain is a minimal stateful JSON-RPC fake for the
// announce_offer_for flow. stored is the current Offers[provider] entry
// (nil = absent); landMode controls what author_submitExtrinsic does:
// "land" writes the announced capacity fields into stored, preserving the
// stored entry's zone + virtualization_capable (the pallet's do_announce
// semantics -- attributes arrive via declare_offer_attributes_for, not
// through the announce), "revert" writes nothing at all (the dispatch
// failed on-chain while the pool accepted the extrinsic -- #318's exact
// scenario), and "reject" fails author_submitExtrinsic itself (the pool
// refused the extrinsic). failOfferReads makes state_getStorage fail for
// the Offers key ONLY -- the nonce read uses a different key and must
// keep working, so the failure lands exactly on the confirmation read.
type announceTestChain struct {
	t *testing.T

	// provider is the account the test exercises: the fake rejects any
	// submitted call that does not target it (a misrouted announce must
	// never land in the fake's Offers entry).
	provider       [32]byte
	mu             sync.Mutex
	stored         *ResourceOffer
	landMode       string
	failOfferReads bool

	offersKey   string
	submissions [][]byte
	askedKeys   []string
	askedBlocks []string
}

func (c *announceTestChain) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			c.t.Fatalf("read request body: %v", err)
		}
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			c.t.Fatalf("decode request body: %v", err)
		}
		result, err := c.dispatch(req.Method, req.Params)
		if err != nil {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":%q}}`, req.ID, err.Error())
			return
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			c.t.Fatalf("marshal result: %v", err)
		}
		w.Header().Set("content-type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, encoded)
	}
}

func (c *announceTestChain) dispatch(method string, params []json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch method {
	case "state_getRuntimeVersion":
		return map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}, nil
	case "chain_getBlockHash":
		return announceTestGenesisHash, nil
	case "chain_getFinalizedHead":
		return announceTestHeadHash, nil
	case "chain_getHeader":
		return map[string]any{
			"parentHash":     announceTestGenesisHash,
			"number":         "0x2a",
			"stateRoot":      announceTestHeadHash,
			"extrinsicsRoot": announceTestHeadHash,
		}, nil
	case "state_getStorage":
		if len(params) != 2 {
			return nil, fmt.Errorf("state_getStorage expects 2 params, got %d", len(params))
		}
		var key, blockHash string
		if err := json.Unmarshal(params[0], &key); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(params[1], &blockHash); err != nil {
			return nil, err
		}
		c.askedKeys = append(c.askedKeys, key)
		c.askedBlocks = append(c.askedBlocks, blockHash)
		if key != c.offersKey {
			// System::Account (the nonce) and anything else: absent => nonce 0.
			return nil, nil
		}
		if c.failOfferReads {
			return nil, fmt.Errorf("fake chain failure on the Offers read")
		}
		if c.stored == nil {
			return nil, nil // null = absent slot
		}
		return "0x" + hex.EncodeToString(encodeResourceOfferForTest(*c.stored)), nil
	case "author_submitExtrinsic":
		if len(params) != 1 {
			return nil, fmt.Errorf("author_submitExtrinsic expects 1 param, got %d", len(params))
		}
		var encoded string
		if err := json.Unmarshal(params[0], &encoded); err != nil {
			return nil, err
		}
		raw, err := decodeHex(encoded)
		if err != nil {
			return nil, err
		}
		c.submissions = append(c.submissions, raw)
		if c.landMode == "reject" {
			return nil, fmt.Errorf("Invalid transaction: StaleNonce")
		}
		provider, cpu, ram, storage, capabilities, err := decodeAnnounceTestCall(raw)
		if err != nil {
			return nil, err
		}
		if provider != c.provider {
			return nil, fmt.Errorf("the submitted call targets provider %x, want %x", provider, c.provider)
		}
		if c.landMode == "land" {
			landed := ResourceOffer{CPUMillicores: cpu, RAMMB: ram, StorageGB: storage, Capabilities: capabilities}
			if c.stored != nil {
				// do_announce PRESERVES the declared attributes across a
				// replacement; a brand-new offer starts at the fail-closed
				// defaults (empty zone, not virtualization-capable).
				landed.Zone = c.stored.Zone
				landed.VirtualizationCapable = c.stored.VirtualizationCapable
			}
			c.stored = &landed
		}
		hash := blake2b.Sum256(raw)
		return "0x" + hex.EncodeToString(hash[:]), nil
	default:
		return nil, fmt.Errorf("unexpected RPC method %q", method)
	}
}

// decodeAnnounceTestCall walks a submitted signed extrinsic back to the
// sudo-wrapped announce_offer_for call and decodes its arguments: the
// extrinsic framing walk is decodeSchedulingTestCall's (same signer
// envelope), then [sudo, call] ++ the resource-market call: pallet index,
// call index, provider AccountId [u8;32], cpu u32 LE, ram u64 LE,
// storage u64 LE, capabilities compact-length-prefixed bytes. ANY other
// shape is an error -- the fake must never land a call it cannot read.
func decodeAnnounceTestCall(raw []byte) (provider [32]byte, cpu uint32, ram, storage uint64, capabilities []byte, err error) {
	_, lenOffset, err := decodeCompactUint(raw)
	if err != nil {
		return provider, 0, 0, 0, nil, fmt.Errorf("decode extrinsic length prefix: %w", err)
	}
	body := raw[lenOffset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64 // version + signerType + account + sigType + signature
	if len(body) < fixedPrefix {
		return provider, 0, 0, 0, nil, fmt.Errorf("extrinsic body shorter than its fixed-size prefix: %d bytes", len(body))
	}
	extra := body[fixedPrefix:]
	if len(extra) < 2 {
		return provider, 0, 0, 0, nil, errors.New("extrinsic body has no extra field")
	}
	// MORTAL era: 2 bytes (the runtime refuses Immortal -- CheckMortalEra).
	afterEra := extra[2:]
	_, nonceLen, err := decodeCompactUint(afterEra)
	if err != nil {
		return provider, 0, 0, 0, nil, fmt.Errorf("decode nonce from extra: %w", err)
	}
	_, tipLen, err := decodeCompactUint(afterEra[nonceLen:])
	if err != nil {
		return provider, 0, 0, 0, nil, fmt.Errorf("decode tip from extra: %w", err)
	}
	call := body[fixedPrefix+2+nonceLen+tipLen:]
	want := []byte{sudoPalletIndex, sudoCallIndex, resourceMarketPalletIndex, announceOfferForCallIndex}
	if len(call) < len(want)+32+4+8+8+1 {
		return provider, 0, 0, 0, nil, fmt.Errorf("call is %x, too short for the sudo(announce_offer_for) shape", call)
	}
	for i, b := range want {
		if call[i] != b {
			return provider, 0, 0, 0, nil, fmt.Errorf("call is %x, want the %s-prefixed sudo(announce_offer_for) shape", call, hex.EncodeToString(want))
		}
	}
	rest := call[len(want):]
	copy(provider[:], rest[:32])
	cpu = binary.LittleEndian.Uint32(rest[32:36])
	ram = binary.LittleEndian.Uint64(rest[36:44])
	storage = binary.LittleEndian.Uint64(rest[44:52])
	capsLen, capsOffset, err := decodeCompactUint(rest[52:])
	if err != nil {
		return provider, 0, 0, 0, nil, fmt.Errorf("decode the capabilities length prefix: %w", err)
	}
	if capsLen > uint64(len(rest)-52-capsOffset) {
		return provider, 0, 0, 0, nil, fmt.Errorf("capabilities length %d exceeds the call's remaining %d bytes", capsLen, len(rest)-52-capsOffset)
	}
	capabilities = append([]byte(nil), rest[52+capsOffset:52+capsOffset+int(capsLen)]...)
	return provider, cpu, ram, storage, capabilities, nil
}

func newAnnounceTestRegistrar(t *testing.T, chain *announceTestChain) *Registrar {
	t.Helper()
	server := httptest.NewServer(chain.handler())
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("configure RPC client: %v", err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	registrar := &Registrar{rpc: rpc, privateKey: privateKey, pollInterval: 5 * time.Millisecond}
	copy(registrar.account[:], privateKey.Public().(ed25519.PublicKey))
	return registrar
}

// shortenConfirmBound overrides the confirmation bound for one test (the
// production default is 15s; a test must not wait it out). The package's
// tests never run in parallel, so the swap is race-free; t.Cleanup
// restores it for the next test.
func shortenConfirmBound(t *testing.T, d time.Duration) {
	t.Helper()
	original := offerAnnouncementConfirmTimeout
	offerAnnouncementConfirmTimeout = d
	t.Cleanup(func() { offerAnnouncementConfirmTimeout = original })
}

func testProvider() [32]byte {
	var provider [32]byte
	provider[0] = 0xaa
	return provider
}

// TestAnnounceOfferForConfirmsTheLandedOffer is the landing case: the
// submission carries the announced fields, the finalized Offers entry
// appears, and AnnounceOfferFor returns nil ONLY after the read-back
// confirms it -- at the Offers key, at the finalized head.
func TestAnnounceOfferForConfirmsTheLandedOffer(t *testing.T) {
	provider := testProvider()
	chain := &announceTestChain{t: t, landMode: "land", provider: provider, offersKey: resourceMarketOfferStorageKey(provider)}
	registrar := newAnnounceTestRegistrar(t, chain)

	want := ResourceOffer{CPUMillicores: 2000, RAMMB: 4096, StorageGB: 100, Capabilities: []byte("gpu,fast-nvme")}
	if err := registrar.AnnounceOfferFor(context.Background(), provider, want); err != nil {
		t.Fatalf("AnnounceOfferFor on a landing chain: %v", err)
	}

	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 1 {
		t.Fatalf("expected exactly 1 submission, got %d", len(chain.submissions))
	}
	gotProvider, cpu, ram, storage, capabilities, err := decodeAnnounceTestCall(chain.submissions[0])
	if err != nil {
		t.Fatalf("the submitted extrinsic is not the expected sudo(announce_offer_for) shape: %v", err)
	}
	if gotProvider != provider || cpu != want.CPUMillicores || ram != want.RAMMB || storage != want.StorageGB ||
		string(capabilities) != string(want.Capabilities) {
		t.Fatalf("the submitted call carries (%x, %d, %d, %d, %q), want (%x, %d, %d, %d, %q)",
			gotProvider, cpu, ram, storage, capabilities, provider, want.CPUMillicores, want.RAMMB, want.StorageGB, want.Capabilities)
	}
	if chain.stored == nil || chain.stored.CPUMillicores != want.CPUMillicores {
		t.Fatalf("the fake never stored the landed offer: %+v", chain.stored)
	}
	// The confirmation read the Offers key, at the finalized head.
	if len(chain.askedKeys) == 0 || chain.askedKeys[len(chain.askedKeys)-1] != chain.offersKey {
		t.Fatalf("the last state_getStorage asked for %v, want the Offers key %s last", chain.askedKeys, chain.offersKey)
	}
	for _, block := range chain.askedBlocks {
		if block != announceTestHeadHash {
			t.Fatalf("a storage read came from block %q, want the finalized head %q", block, announceTestHeadHash)
		}
	}
}

// TestAnnounceOfferForFailsWhenTheOfferNeverLands is #318's core case:
// the pool accepted the extrinsic, the dispatch reverted on-chain (the
// fake lands nothing), and the confirmation must end in the NAMED error
// -- never a silent success the reconciler would treat as published.
func TestAnnounceOfferForFailsWhenTheOfferNeverLands(t *testing.T) {
	shortenConfirmBound(t, 150*time.Millisecond)
	provider := testProvider()
	chain := &announceTestChain{t: t, landMode: "revert", provider: provider, offersKey: resourceMarketOfferStorageKey(provider)}
	registrar := newAnnounceTestRegistrar(t, chain)

	want := ResourceOffer{CPUMillicores: 2000, RAMMB: 4096, StorageGB: 100}
	err := registrar.AnnounceOfferFor(context.Background(), provider, want)
	if !errors.Is(err, ErrOfferAnnouncementUnconfirmed) {
		t.Fatalf("AnnounceOfferFor on a reverting dispatch = %v, want ErrOfferAnnouncementUnconfirmed", err)
	}
	if !strings.Contains(err.Error(), "no Offers entry") {
		t.Fatalf("the error does not report what the finalized read showed (absence): %v", err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 1 {
		t.Fatalf("expected the submission to have been made (then waited on), got %d", len(chain.submissions))
	}
}

// TestAnnounceOfferForFailsWhenTheFinalizedOfferDiffers is the mismatch
// case: a stale offer is already published and the new announce reverts,
// so the finalized state carries a DIFFERENT offer. The named error must
// fire and its detail must name the stale values (an operator reading the
// log can tell "reverted, old offer still up" from "nothing published").
func TestAnnounceOfferForFailsWhenTheFinalizedOfferDiffers(t *testing.T) {
	shortenConfirmBound(t, 150*time.Millisecond)
	provider := testProvider()
	stale := ResourceOffer{CPUMillicores: 1000, RAMMB: 2048, StorageGB: 50, Zone: "eu-west-1", VirtualizationCapable: true}
	chain := &announceTestChain{t: t, landMode: "revert", stored: &stale, provider: provider, offersKey: resourceMarketOfferStorageKey(provider)}
	registrar := newAnnounceTestRegistrar(t, chain)

	want := ResourceOffer{CPUMillicores: 4000, RAMMB: 8192, StorageGB: 200}
	err := registrar.AnnounceOfferFor(context.Background(), provider, want)
	if !errors.Is(err, ErrOfferAnnouncementUnconfirmed) {
		t.Fatalf("AnnounceOfferFor against a stale differing offer = %v, want ErrOfferAnnouncementUnconfirmed", err)
	}
	if !strings.Contains(err.Error(), "a different offer") || !strings.Contains(err.Error(), "cpu=1000") {
		t.Fatalf("the error does not name the stale finalized offer: %v", err)
	}
}

// TestAnnounceOfferForSurfacesReadBackFailures is the RPC-failure case:
// the confirmation read fails at the transport level. Unknown is NOT
// absent -- the read error itself must surface, never the
// "never landed" verdict (the offer may well have landed; the bridge
// simply cannot see it).
func TestAnnounceOfferForSurfacesReadBackFailures(t *testing.T) {
	provider := testProvider()
	chain := &announceTestChain{t: t, landMode: "land", failOfferReads: true, provider: provider, offersKey: resourceMarketOfferStorageKey(provider)}
	registrar := newAnnounceTestRegistrar(t, chain)

	want := ResourceOffer{CPUMillicores: 2000, RAMMB: 4096, StorageGB: 100}
	err := registrar.AnnounceOfferFor(context.Background(), provider, want)
	if err == nil {
		t.Fatal("AnnounceOfferFor succeeded although every confirmation read failed")
	}
	if errors.Is(err, ErrOfferAnnouncementUnconfirmed) {
		t.Fatalf("a failed read surfaced as the never-landed verdict -- unknown is not absent: %v", err)
	}
	if !strings.Contains(err.Error(), "read back the announced offer") {
		t.Fatalf("the error does not name the read-back step: %v", err)
	}
}

// TestAnnounceOfferForSurfacesSubmissionRejection: the pool refuses the
// extrinsic (the bridge key's nonce contention). The submission error
// surfaces as itself; there is nothing to confirm, so the confirmation
// read must not even run.
func TestAnnounceOfferForSurfacesSubmissionRejection(t *testing.T) {
	provider := testProvider()
	chain := &announceTestChain{t: t, landMode: "reject", provider: provider, offersKey: resourceMarketOfferStorageKey(provider)}
	registrar := newAnnounceTestRegistrar(t, chain)

	want := ResourceOffer{CPUMillicores: 2000, RAMMB: 4096, StorageGB: 100}
	err := registrar.AnnounceOfferFor(context.Background(), provider, want)
	if err == nil {
		t.Fatal("AnnounceOfferFor succeeded although the pool rejected the extrinsic")
	}
	if errors.Is(err, ErrOfferAnnouncementUnconfirmed) {
		t.Fatalf("a pool rejection surfaced as the never-landed verdict: %v", err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	for _, key := range chain.askedKeys {
		if key == chain.offersKey {
			t.Fatal("the Offers read ran although the submission was rejected -- nothing to confirm")
		}
	}
}

// TestAnnounceOfferForAcceptsAnAttributePreservingReplacement pins the
// matcher's semantics against the pallet's: do_announce PRESERVES
// zone + virtualization_capable across a replacement (they are declared
// via declare_offer_attributes_for, a call this bridge does not make). An
// announce whose capacity fields land while the stored entry's declared
// attributes survive IS a success -- comparing zone/virt here would
// report a permanent mismatch for every provider with declared
// attributes.
func TestAnnounceOfferForAcceptsAnAttributePreservingReplacement(t *testing.T) {
	provider := testProvider()
	stored := ResourceOffer{CPUMillicores: 1000, RAMMB: 2048, StorageGB: 50, Capabilities: []byte("old"), Zone: "eu-west-1", VirtualizationCapable: true}
	chain := &announceTestChain{t: t, landMode: "land", stored: &stored, provider: provider, offersKey: resourceMarketOfferStorageKey(provider)}
	registrar := newAnnounceTestRegistrar(t, chain)

	want := ResourceOffer{CPUMillicores: 4000, RAMMB: 8192, StorageGB: 200}
	if err := registrar.AnnounceOfferFor(context.Background(), provider, want); err != nil {
		t.Fatalf("AnnounceOfferFor on an attribute-preserving replacement: %v", err)
	}

	chain.mu.Lock()
	defer chain.mu.Unlock()
	if chain.stored == nil {
		t.Fatal("the fake stored nothing")
	}
	if chain.stored.CPUMillicores != want.CPUMillicores || chain.stored.RAMMB != want.RAMMB || chain.stored.StorageGB != want.StorageGB {
		t.Fatalf("the landed offer lost the announced capacity: %+v", *chain.stored)
	}
	if chain.stored.Zone != "eu-west-1" || !chain.stored.VirtualizationCapable {
		t.Fatalf("the fake did not preserve the declared attributes across the replacement: %+v", *chain.stored)
	}
}

// TestAnnounceOfferForSurfacesCallerCancellation: a shutdown mid-
// confirmation is a cancellation, not "the chain never landed it" -- the
// ctx error surfaces, never the named verdict (an operator seeing
// ErrOfferAnnouncementUnconfirmed must be able to trust it means the
// bound expired against successful reads).
func TestAnnounceOfferForSurfacesCallerCancellation(t *testing.T) {
	shortenConfirmBound(t, 30*time.Second) // far longer than the test's cancellation
	provider := testProvider()
	chain := &announceTestChain{t: t, landMode: "revert", provider: provider, offersKey: resourceMarketOfferStorageKey(provider)}
	registrar := newAnnounceTestRegistrar(t, chain)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	defer cancel()

	want := ResourceOffer{CPUMillicores: 2000, RAMMB: 4096, StorageGB: 100}
	err := registrar.AnnounceOfferFor(ctx, provider, want)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("AnnounceOfferFor on a cancelled context = %v, want the cancellation itself", err)
	}
	if errors.Is(err, ErrOfferAnnouncementUnconfirmed) {
		t.Fatalf("the cancellation surfaced as the never-landed verdict: %v", err)
	}
}
