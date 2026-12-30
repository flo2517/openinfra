// Package tenantclient is the tenant side of ADR-045 §3-§4 (issue #229
// slice 2): the client a TENANT runs to submit a workload-spec request
// themselves -- sign `schedule_workload` with their own wallet key (the
// signature that makes them the lease's `consumer`, ADR-045 §1), wait for
// the chain's decision, read the chosen provider's published encryption
// key, seal the spec envelope to it, and deliver it to the mailbox
// locators. "A Portal never signs for the tenant" (ADR-045 §1): this
// client runs tenant-side and holds the tenant's key; nothing here talks
// to a Control Plane.
//
// # The flow (ADR-045 §3, steps 1-4)
//
//  1. Build `spec_bytes` (the pinned serialization: salt ‖ payload --
//     spec.go), compute `spec_hash = sha256("openinfra-spec-v2\0" ||
//     spec_bytes)` (blockchainbridge.CanonicalSpecHashV2, #291's merged
//     formula), and sign+submit `schedule_workload(spec_hash, …, delivery)`
//     with the tenant's Ed25519 key.
//  2. Wait for the decision: `ScheduledWorkloads[spec_hash]` appears at a
//     finalized head -> the lease id + the consumer (checked == the tenant's
//     account).
//  3. Read the chosen provider's `EncryptionKeys[provider]` (the 1216-byte
//     X-Wing key #291's set_encryption_key stores; absence = the provider
//     is not eligible for v2 -- a loud failure, never a fallback).
//  4. Seal `spec_bytes` to that key under the bound info
//     (`hybridkem.EnvelopeInfo(genesis, lease_id)`), sign the envelope for
//     PutEnvelope with the same key (ADR-045 Amendment 1: the mailbox
//     accepts only a signature by the lease's `consumer`), and PUT the
//     signed envelope to every delivery locator (one signing, many
//     locators).
//
// # The call encoding, and its runtime pin
//
// `schedule_workload`'s SCALE encoding here (pallet 19, call 0) carries the
// ADR-045 §4 `delivery` argument -- up to two 128-byte locators. That
// argument landed on chain with #296 (spec_version 13 / transaction_version
// 6): `SupportedSpecVersion`/`SupportedTransactionVersion` pin the call
// vocabulary, and this client refuses any other chain BY NAME -- the same
// exact-match posture the bridge and the Agent carry. The pins track main at
// merge time: THIS branch (#298, #230's fees) renumbers the runtime to 15/8
// and resyncs the pair here in the same change -- the fifth aligned location
// (runtime lib.rs, blockchainbridge/registrar.go, the networkvalidator fake
// chain, agent-chain's EXPECTED_*, and this one); #295 (the escrow legacy
// quarantine) landed the 13/6 -> 14/7 resync first, so this PR takes
// main+1. drift_test.go is the drift detector so the next bump cannot forget
// the tenant client.
//
// # What the tenant key is
//
// A 32-byte Ed25519 seed (the wallet file): the runtime's MultiSignature
// over AccountId32 accepts it (ADR-045 §1's "no runtime change" -- the same
// keys ADR-014's wallet login accepts). Sr25519 is future work (the account
// derivation and the signature-type byte differ; v1 is Ed25519 only).
package tenantclient

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
)

// The call-encoding constants (the on-chain contract this client encodes
// against -- see the package doc's runtime pin).
const (
	// SchedulingPalletIndex is pallet-scheduling's runtime pallet index
	// (construct_runtime order; the Agent's agent-chain carries the same
	// constant for its own calls).
	SchedulingPalletIndex = 19
	// ScheduleWorkloadCallIndex is schedule_workload's call_index (0).
	ScheduleWorkloadCallIndex = 0
	// SpecVersionV2 is ADR-045 §2's tenant-signed commitment version.
	SpecVersionV2 = 2
	// MaxDeliveryLocators is ADR-045 §4's bound (two locators per lease).
	MaxDeliveryLocators = 2
	// LocatorLen is ADR-045 §4's per-locator bound (128 bytes).
	LocatorLen = 128
	// RuntimeExtrinsicVersion is the TxExtension envelope version (the
	// extrinsic shape is independent of spec_version; the bridge and the
	// Agent carry the same constant).
	RuntimeExtrinsicVersion = 4
)

// SupportedSpecVersion / SupportedTransactionVersion pin the call vocabulary
// this client encodes against: the runtime as of #231 slice 3/6 (ADR-047 §4
// + Amendment 1 + Amendment 2 -- settle_provider_reward: pallet-rewards gains
// the permissionless settle_provider_reward, a NEW call encoding joins the
// chain's call space, so both pins move -- #255's rule; pallet-escrow's
// EscrowRecord gains last_period_end_block, a storage-layout change behind
// the versioned MigrateEscrowPeriodBlock -- no encoding this client signs
// changes; issue #333, ADR-049 stage A, then moved 18/10 -> 20/12: the inert
// pallet-governance adds calls at pallet index 21, none this client signs).
// The pins track main
// at merge time -- see the package doc's runtime pin and drift_test.go (the
// fifth aligned location; the drift detector fails the build when the
// runtime renumbers and this pair does not follow).
// 19/11 after ADR-047 slice 6/6 removed calculate_reward and RewardOrigin:
// a call removal moves transaction_version, so this pair moves with it.
// SupportedSpecVersion and SupportedTransactionVersion are generated into
// runtime_version_generated.go (make sdk-sync), from the runtime metadata.

// Errors, all named refusals.
var (
	// ErrBadSeed reports a wallet seed that is not 32 bytes.
	ErrBadSeed = errors.New("tenantclient: the wallet seed must be exactly 32 bytes (Ed25519)")
	// ErrVersionMismatch reports a chain whose runtime version is not the
	// pinned pair (the call vocabulary differs -- refusing is the exact-match
	// posture, never a guess).
	ErrVersionMismatch = errors.New("tenantclient: unsupported runtime version")
	// ErrNoEncryptionKey reports the chosen provider publishing no
	// encryption key (ADR-045 §3: not eligible for v2 workloads).
	ErrNoEncryptionKey = errors.New("tenantclient: the chosen provider has no published encryption key (not eligible for v2 workloads, ADR-045 §3)")
	// ErrConsumerMismatch reports the scheduling decision naming a different
	// consumer than the submitting account (the idempotency key was taken).
	ErrConsumerMismatch = errors.New("tenantclient: the lease's consumer is not this tenant's account")
	// ErrSpecHashMismatch reports the finalized lease's resource_hash
	// differing from the spec hash this client committed (chain state and
	// the request disagree -- refusing, never proceeding).
	ErrSpecHashMismatch = errors.New("tenantclient: the finalized lease's resource_hash does not match the committed spec hash")
	// ErrTooManyLocators reports more than ADR-045 §4's two locators.
	ErrTooManyLocators = errors.New("tenantclient: at most two delivery locators (ADR-045 §4)")
	// ErrLocatorTooLong reports a locator above ADR-045 §4's 128 bytes.
	ErrLocatorTooLong = errors.New("tenantclient: a delivery locator exceeds 128 bytes (ADR-045 §4)")
	// ErrTimedOut reports the scheduling decision not finalizing in time.
	ErrTimedOut = errors.New("tenantclient: the scheduling decision did not finalize in time")
	// ErrWorkloadIDNotUUID reports a workload id that is not a UUID: the
	// system-wide workload-id contract -- internal/workloadapi's uuid.Parse
	// on the Control Plane's submit path, the Agent executor's deploy gate
	// (Uuid::parse_str, "workload_id must be a UUID") -- refuses any other
	// form (#319). A non-UUID id would otherwise be scheduled + delivered
	// and refused only at the Agent; the client refuses it before signing
	// schedule_workload instead.
	ErrWorkloadIDNotUUID = errors.New("tenantclient: the workload id must be a UUID")
)

// Client is the tenant's chain client: reads, the schedule_workload call
// encoding, and the Ed25519 signing/submission the tenant-signed flow needs.
type Client struct {
	rpc        *blockchainbridge.RPCClient
	httpClient *http.Client
	privateKey ed25519.PrivateKey
	// signer is the seed's public key: it signs, and its own nonce and balance pay the fee.
	signer [32]byte
	// account is the account the calls are for: the signer's own, or, after ActForItsAccount, the account whose key
	// it now is (ADR-049 Amendment 6).
	account [32]byte
	// pinned, when set, is the one chain genesis this client signs for (see PinGenesis).
	pinned *[32]byte
	// extrinsicOutcome, when set, replaces blockchainbridge.ExtrinsicOutcome
	// (tests only: the fake chain has no block that holds an extrinsic).
	extrinsicOutcome func(ctx context.Context, hash [32]byte, sinceBlock uint64) (string, error)
}

// NewClient builds the client from a chain endpoint and the tenant's 32-byte
// Ed25519 seed. The account IS the seed's public key (the runtime's
// AccountId32 over MultiSignature::Ed25519 -- ADR-045 §1).
func NewClient(endpoint string, seed []byte, httpClient *http.Client) (*Client, error) {
	account, err := AccountFromSeed(seed)
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoint, httpClient)
	if err != nil {
		return nil, fmt.Errorf("chain RPC client: %w", err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	return &Client{rpc: rpc, httpClient: httpClient, privateKey: privateKey, signer: account, account: account}, nil
}

// HTTPClient exposes the client's HTTP transport (the mailbox PUTs ride it:
// the caller's timeout budget applies to the delivery step too).
func (c *Client) HTTPClient() *http.Client {
	return c.httpClient
}

// AccountFromSeed derives the tenant's on-chain account from the 32-byte
// Ed25519 seed: the account IS the seed's public key (the runtime's
// AccountId32 over MultiSignature::Ed25519 -- ADR-045 §1). Standalone (the
// derivation NewClient rides) so tooling can derive the account WITHOUT a
// chain endpoint: `tenantctl account --wallet <seed>` feeds
// deployments/scripts/fund-dev-providers.sh (ADR-044 Amendment 1 rule 5's
// dev funding path), which funds the tenant's ADR-046 §2 operational float
// (fees + schedule_workload's deposit) before `submit` -- a tenant has no
// join flow, and the Control Plane never funds it (rule 5; owner decision
// 2026-12-09, option 1).
func AccountFromSeed(seed []byte) ([32]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return [32]byte{}, ErrBadSeed
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	var account [32]byte
	copy(account[:], privateKey.Public().(ed25519.PublicKey))
	return account, nil
}

// ErrActsForAnotherAccount refuses to sign with a key that a rotation put in force for another account, in a command
// that would treat the key as the account.
var ErrActsForAnotherAccount = errors.New("tenantclient: this key is the key in force of another account since `keys rotate`, and this command can't act for that account yet; nothing was signed")

// ActForItsAccount makes the client act for the account its key was rotated in for, if any: Account then is that
// account, and every call is sent through Keys.act_as. A key that is no longer in force is refused. Call it before
// Account is read. A workload's order calls it; a queue's setup is still signed by the account's first key, so
// the queue commands must not call it, but for `queue retire` and `queue remove`, which no node reads a signature of.
func (c *Client) ActForItsAccount(ctx context.Context) error {
	account, err := c.actingAccount(ctx)
	if err != nil {
		return err
	}
	c.account = account
	return nil
}

func (c *Client) actingAccount(ctx context.Context) ([32]byte, error) {
	account, err := blockchainbridge.ActingAccount(ctx, c.rpc, c.signer)
	if err != nil {
		return account, fmt.Errorf("tenantclient: which account this key acts for: %w; nothing was signed", err)
	}
	return account, nil
}

// AccountAt is the account this key acts for at the finalized head the caller pinned. A command that reads a lease at
// that head compares the lease's consumer with it, so the key and the lease describe one block (ADR-045 Amendment 12).
func (c *Client) AccountAt(ctx context.Context, head string) ([32]byte, error) {
	account, err := blockchainbridge.ActingAccountAt(ctx, c.rpc, c.signer, head)
	if err != nil {
		return account, fmt.Errorf("tenantclient: which account this key acts for: %w; nothing was signed", err)
	}
	return account, nil
}

// Account is the account the calls are for: the seed's public key, or the account it acts for (ActForItsAccount).
func (c *Client) Account() [32]byte {
	return c.account
}

// RPC exposes the underlying JSON-RPC client (the delivery step's genesis
// read and the mailbox's own client are built by the caller).
func (c *Client) RPC() *blockchainbridge.RPCClient {
	return c.rpc
}

// FinalizedHead returns the chain's finalized head hash.
func (c *Client) FinalizedHead(ctx context.Context) (string, error) {
	return c.rpc.FinalizedHead(ctx)
}

// GenesisHash returns the genesis BLOCK hash (the envelope info's chain
// binding -- ADR-045 §3: an envelope for one chain never opens on another).
func (c *Client) GenesisHash(ctx context.Context) ([32]byte, error) {
	genesisHex, err := c.rpc.BlockHash(ctx, 0)
	if err != nil {
		return [32]byte{}, fmt.Errorf("genesis block hash: %w", err)
	}
	decoded, err := decode32(genesisHex)
	if err != nil {
		return [32]byte{}, err
	}
	return decoded, nil
}

// RuntimeVersion returns the chain's runtime version (the caller checks it
// against the pinned pair -- EnsureVersionBelow).
func (c *Client) RuntimeVersion(ctx context.Context) (blockchainbridge.RuntimeVersion, error) {
	return c.rpc.RuntimeVersion(ctx)
}

// EnsureVersion checks the chain reports the pinned pair, refusing any
// other (the exact-match posture: the call vocabulary and the storage
// layouts this client encodes/reads against are valid for exactly one
// runtime -- see the package doc).
func (c *Client) EnsureVersion(ctx context.Context) error {
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	if version.SpecVersion != SupportedSpecVersion || version.TransactionVersion != SupportedTransactionVersion {
		return fmt.Errorf("%w: chain reports spec=%d transaction=%d, this client encodes against spec=%d transaction=%d",
			ErrVersionMismatch, version.SpecVersion, version.TransactionVersion,
			SupportedSpecVersion, SupportedTransactionVersion)
	}
	return nil
}

// AccountNonce reads the next nonce the pool accepts for the tenant account:
// system_accountNextIndex, which counts transactions still pending. The finalized
// nonce would reuse the nonce of a pending transaction, and the pool would refuse
// it as outdated. An absent account has nonce 0, which the node reports itself.
func (c *Client) AccountNonce(ctx context.Context) (uint64, error) {
	return c.rpc.AccountNextIndex(ctx, SS58Address(c.signer))
}

// ScheduleParams is schedule_workload's argument set (the tenant's request).
type ScheduleParams struct {
	// SpecHash is the v2 commitment: sha256("openinfra-spec-v2\0" ||
	// spec_bytes) over the EXACT spec_bytes the client seals (BuildSpecBytes).
	SpecHash [32]byte
	// Profile selects the scoring profile (shared.proto's WorkloadProfile
	// values; unknown values fall back to the runtime's fallback row).
	Profile uint8
	// CPUMillicores / RAMMB / StorageGB are the declared requirements (the
	// capacity the chain reserves and the Agent's check 3 bounds the spec by).
	CPUMillicores uint32
	RAMMB         uint64
	StorageGB     uint64
	// GPUCount is ADR-054's whole-GPU request (0 = none).
	GPUCount uint8
	// Zone constrains the candidate set ("" = no zone constraint).
	Zone string
	// MinReputationBps is the reputation floor (0 = none, 10_000 max).
	MinReputationBps uint16
	// RequiresVM fail-closes the candidate set to VM-capable providers.
	RequiresVM bool
	// DurationBlocks is the lease term in blocks.
	DurationBlocks uint32
	// DeliveryLocators are ADR-045 §4's mailbox locators (at most two, at
	// most 128 bytes each; encoded as fixed 128-byte arrays, zero-padded).
	DeliveryLocators []string
}

// EncodeScheduleWorkloadCall SCALE-encodes the schedule_workload call:
//
//	[19, 0] ++ spec_hash(32) ++ profile(1)
//	  ++ requirements: cpu(u32 LE) ram(u64 LE) storage(u64 LE)
//	  ++ constraints: compact(len(zone)) zone min_reputation(u16 LE) requires_vm(1)
//	  ++ duration(u32 LE)
//	  ++ spec_version(1)
//	  ++ delivery: compact(count) count × 128 bytes (zero-padded locators)
//
// The delivery argument is ADR-045 §4's bounded `delivery` (the on-chain
// half of #229 slice 2 -- see the package doc's runtime pin). BoundedVec
// encodes as compact(count) ++ elements; each locator is a FIXED [u8; 128]
// (the contract the Agent's codec decodes against -- PR body, contract
// section).
func EncodeScheduleWorkloadCall(p ScheduleParams) ([]byte, error) {
	if len(p.DeliveryLocators) > MaxDeliveryLocators {
		return nil, ErrTooManyLocators
	}
	call := make([]byte, 0, 2+32+1+20+2+128*MaxDeliveryLocators+4+1+1)
	call = append(call, SchedulingPalletIndex, ScheduleWorkloadCallIndex)
	call = append(call, p.SpecHash[:]...)
	call = append(call, p.Profile)
	// BoundedRequirements: plain fixed-width fields (the pallet declares no
	// #[codec(compact)] on them).
	call = binary.LittleEndian.AppendUint32(call, p.CPUMillicores)
	call = binary.LittleEndian.AppendUint64(call, p.RAMMB)
	call = binary.LittleEndian.AppendUint64(call, p.StorageGB)
	call = append(call, p.GPUCount)
	// BoundedConstraints: required_zone BoundedVec<u8> (compact length +
	// bytes), min_reputation_bps u16, requires_vm bool.
	call = append(call, blockchainbridge.CompactUint(uint64(len(p.Zone)))...)
	call = append(call, p.Zone...)
	call = binary.LittleEndian.AppendUint16(call, p.MinReputationBps)
	if p.RequiresVM {
		call = append(call, 1)
	} else {
		call = append(call, 0)
	}
	call = binary.LittleEndian.AppendUint32(call, p.DurationBlocks)
	call = append(call, SpecVersionV2)
	// delivery: BoundedVec<[u8; 128], 2>.
	call = append(call, blockchainbridge.CompactUint(uint64(len(p.DeliveryLocators)))...)
	for _, locator := range p.DeliveryLocators {
		if len(locator) > LocatorLen {
			return nil, fmt.Errorf("%w: %q is %d bytes", ErrLocatorTooLong, locator, len(locator))
		}
		padded := make([]byte, LocatorLen)
		copy(padded, locator)
		call = append(call, padded...)
	}
	return call, nil
}

// mortalExtra is the mortal-era `extra`, exactly the bridge's signCall
// shape: Era (2 bytes, period 64 anchored at the verified finalized head)
// ++ compact(nonce) ++ compact(tip 0). The era bytes come from the bridge's
// OWN EncodeMortalEra (owner directive 2026-12-09 pass 2: "tenantctl doit
// passer en ère mortelle ... MIRROR exactement le chemin bridge Go" --
// reuse of the bridge's mechanism, not a second copy to drift).
func mortalExtra(nonce uint64, anchor blockchainbridge.EraAnchor) []byte {
	extra := blockchainbridge.EncodeMortalEra(anchor.Number)
	extra = append(extra, blockchainbridge.CompactUint(nonce)...)
	extra = append(extra, blockchainbridge.CompactUint(0)...)
	return extra
}

// signingPayload is the shared payload construction (SignAndSubmit signs
// it; SigningPayload exposes it for the vector tests): payload = call ++
// extra ++ spec_version ++ transaction_version ++ genesis ++ anchor.Hash,
// blake2b-256-hashed above 256 bytes. The trailing implicit is the hash of
// the era's BIRTH block (the runtime's CheckMortality): an era anchored at
// H has birth == H for every validation block in [H, H+64), so the client
// signs the anchor's own hash -- an Immortal era's birth block was 0 (the
// genesis), which is why the pre-#230 payload ended in genesis twice, and
// why the runtime refuses that shape outright (CheckMortalEra).
func signingPayload(
	call []byte,
	nonce uint64,
	version blockchainbridge.RuntimeVersion,
	genesis [32]byte,
	anchor blockchainbridge.EraAnchor,
) []byte {
	extra := mortalExtra(nonce, anchor)
	payload := append(append([]byte{}, call...), extra...)
	implicit := make([]byte, 8, 8+64)
	binary.LittleEndian.PutUint32(implicit[0:4], version.SpecVersion)
	binary.LittleEndian.PutUint32(implicit[4:8], version.TransactionVersion)
	implicit = append(implicit, genesis[:]...)
	implicit = append(implicit, anchor.Hash[:]...)
	payload = append(payload, implicit...)
	if len(payload) > 256 {
		digest := blake2b.Sum256(payload)
		payload = digest[:]
	}
	return payload
}

// SignAndSubmit signs `call` for the given nonce/version/genesis with the
// tenant's Ed25519 key and submits it, returning the extrinsic hash. Since
// #230/ADR-046 the era is MORTAL: the anchor is read at signing time from
// the chain's verified finalized head (blockchainbridge.FinalizedEraAnchor
// -- the bridge's own function: same head, same EncodeMortalEra encoder,
// same payload shape as the bridge's signCall; the committed cross-language
// vectors pin identical bytes on all three stacks -- this client's
// client_test.go, the bridge's registrar_mortal_test.go, and the Agent's
// codec.rs). The runtime refuses Immortal eras (CheckMortalEra), so this
// is the only shape the client produces.
func (c *Client) SignAndSubmit(
	ctx context.Context,
	call []byte,
	nonce uint64,
	version blockchainbridge.RuntimeVersion,
	genesis [32]byte,
) (string, error) {
	anchor, err := blockchainbridge.FinalizedEraAnchor(ctx, c.rpc)
	if err != nil {
		return "", fmt.Errorf("mortal era anchor: %w", err)
	}
	// Read again for every call: the caller's checks were made for c.account, so a key that acts for another one is
	// refused here rather than charged to it.
	acting, err := c.actingAccount(ctx)
	if err != nil {
		return "", err
	}
	if acting != c.account {
		return "", ErrActsForAnotherAccount
	}
	if acting != c.signer {
		call = blockchainbridge.ActAsCall(acting, call)
	}
	payload := signingPayload(call, nonce, version, genesis, anchor)
	signature := ed25519.Sign(c.privateKey, payload)
	extrinsic := BuildSignedExtrinsic(c.signer, call, nonce, signature, anchor)
	hash, err := c.rpc.SubmitExtrinsic(ctx, "0x"+hex.EncodeToString(extrinsic))
	var rpcError *blockchainbridge.RPCError
	if errors.As(err, &rpcError) && rpcError.Code == poolAlreadyImportedCode {
		// The pool already holds this exact extrinsic: the hash covers the
		// signed bytes, so "already imported" means ours. This applies to
		// EVERY submission, not only a failover resubmission. Failover after
		// a lost answer (ADR-064 §4) is one way to get here, and a plain
		// retry of the same signed bytes is another. Either way the
		// extrinsic is in the pool, so this is reported as submitted, with
		// the hash computed locally as the node would have returned it.
		digest := blake2b.Sum256(extrinsic)
		return "0x" + hex.EncodeToString(digest[:]), nil
	}
	return hash, err
}

// poolAlreadyImportedCode is the JSON-RPC error code Substrate's transaction
// pool returns for an extrinsic whose hash it already holds.
const poolAlreadyImportedCode = 1013

// SignEnvelope signs an envelope for PutEnvelope (ADR-045 Amendment 1,
// issue #300 item 1) and returns the wire shape (scheme tag ++ 64-byte
// signature, envelopesig.SignatureLen bytes): the signature is by the
// tenant's Ed25519 key -- the SAME key that signed schedule_workload (the
// account IS the lease's `consumer`, ADR-045 §1: no new key, no
// registration) -- over
// sha256("openinfra-envelope-signature-v1\0" || genesis || lease_id ||
// sha256(envelope)), the message internal/envelopesig composes and the
// mailbox verifies. One signing serves every locator: the message binds
// genesis + lease_id + the envelope's hash, none of which is the locator
// (Amendment 1's "the tenant signs once, delivers many").
func (c *Client) SignEnvelope(genesis [32]byte, leaseID uint64, envelope []byte) []byte {
	return envelopesig.Sign(c.privateKey, genesis, leaseID, envelope)
}

// SigningPayload exposes the payload SignAndSubmit signs (the vector tests
// pin it against the bridge's committed construction).
func (c *Client) SigningPayload(
	call []byte,
	nonce uint64,
	version blockchainbridge.RuntimeVersion,
	genesis [32]byte,
	anchor blockchainbridge.EraAnchor,
) []byte {
	return signingPayload(call, nonce, version, genesis, anchor)
}

// BuildSignedExtrinsic assembles the extrinsic around a signature (the same
// vector-test seam SignAndSubmit uses internally): body = [0x80|ext_version,
// MultiAddress::Id tag, account, sig-type 0, signature, extra (mortal era ++
// nonce ++ tip), call]; extrinsic = compact(len) ++ body. The era travels
// in `extra`, not in the body's second byte (the MultiAddress tag).
func BuildSignedExtrinsic(account [32]byte, call []byte, nonce uint64, signature []byte, anchor blockchainbridge.EraAnchor) []byte {
	extra := mortalExtra(nonce, anchor)
	body := []byte{0x80 | RuntimeExtrinsicVersion, 0}
	body = append(body, account[:]...)
	body = append(body, 0)
	body = append(body, signature...)
	body = append(body, extra...)
	body = append(body, call...)
	return append(blockchainbridge.CompactUint(uint64(len(body))), body...)
}

// ScheduledWorkload reads pallet_scheduling::ScheduledWorkloads[spec_hash]
// at the finalized head: the lease the chain decided + the consumer that
// submitted (the forward idempotency index, #291's layout: lease_id u64 LE
// ++ consumer 32).
func (c *Client) ScheduledWorkload(ctx context.Context, specHash [32]byte) (leaseID uint64, consumer [32]byte, found bool, err error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, consumer, false, err
	}
	value, found, err := c.rpc.Storage(ctx,
		blockchainbridge.MapStorageKey("Scheduling", "ScheduledWorkloads", specHash[:]), head)
	if err != nil || !found {
		return 0, consumer, false, err
	}
	if len(value) != 40 {
		return 0, consumer, false, fmt.Errorf(
			"tenantclient: ScheduledWorkloads[%x] is %d bytes, expected exactly 40 (lease_id u64 + consumer)",
			specHash, len(value))
	}
	leaseID = binary.LittleEndian.Uint64(value[:8])
	copy(consumer[:], value[8:])
	return leaseID, consumer, true, nil
}

// WaitForScheduledWorkload polls the forward idempotency index at the
// finalized head until the decision appears (bounded: timeout, poll
// interval). The submission was accepted for relay; the FINALIZED index is
// the evidence (AGENTS.md's finality rule -- never a relay acknowledgement).
func (c *Client) WaitForScheduledWorkload(
	ctx context.Context,
	specHash [32]byte,
	timeout, poll time.Duration,
) (uint64, [32]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		leaseID, consumer, found, err := c.ScheduledWorkload(ctx, specHash)
		if err != nil {
			return 0, consumer, err
		}
		if found {
			return leaseID, consumer, nil
		}
		if time.Now().After(deadline) {
			return 0, consumer, ErrTimedOut
		}
		select {
		case <-ctx.Done():
			return 0, consumer, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// FinalizedLease is the lease record the delivery step needs.
type FinalizedLease struct {
	Provider     [32]byte
	Consumer     [32]byte
	ResourceHash [32]byte
	State        byte
	Start, End   uint32
}

// Lease reads pallet_lease::Leases[lease_id] at the finalized head (the
// 105-byte fixed layout the Rust codec and registrar.go pin).
func (c *Client) Lease(ctx context.Context, leaseID uint64) (FinalizedLease, bool, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return FinalizedLease{}, false, err
	}
	return c.LeaseAt(ctx, leaseID, head)
}

// LeaseAt reads Leases[lease_id] at the given block hash, so a caller that
// reads several items can pin them all to one head (SV5).
func (c *Client) LeaseAt(ctx context.Context, leaseID uint64, head string) (FinalizedLease, bool, error) {
	var lease FinalizedLease
	value, found, err := c.rpc.Storage(ctx, blockchainbridge.LeaseStorageKey(leaseID), head)
	if err != nil || !found {
		return lease, false, err
	}
	if len(value) != 105 {
		return lease, false, fmt.Errorf("tenantclient: Leases[%d] is %d bytes, expected exactly 105", leaseID, len(value))
	}
	copy(lease.Provider[:], value[:32])
	copy(lease.Consumer[:], value[32:64])
	copy(lease.ResourceHash[:], value[64:96])
	lease.Start = binary.LittleEndian.Uint32(value[96:100])
	lease.End = binary.LittleEndian.Uint32(value[100:104])
	lease.State = value[104]
	return lease, true, nil
}

// EncryptionKey reads pallet_provider_registry::EncryptionKeys[provider] at
// the finalized head: the 1216-byte X-Wing encapsulation key (#291). Not
// found = the provider published no key (ADR-045 §3: not eligible for v2 --
// the caller fails loudly, never falls back).
func (c *Client) EncryptionKey(ctx context.Context, provider [32]byte) ([]byte, bool, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return nil, false, err
	}
	return c.EncryptionKeyAt(ctx, provider, head)
}

// EncryptionKeyAt reads EncryptionKeys[provider] at the given block hash (SV5).
func (c *Client) EncryptionKeyAt(ctx context.Context, provider [32]byte, head string) ([]byte, bool, error) {
	value, found, err := c.rpc.Storage(ctx, blockchainbridge.EncryptionKeysStorageKey(provider), head)
	if err != nil || !found {
		return nil, false, err
	}
	if len(value) != hybridkem.PublicKeySize {
		return nil, false, fmt.Errorf(
			"tenantclient: EncryptionKeys[%x] is %d bytes, expected exactly %d",
			provider, len(value), hybridkem.PublicKeySize)
	}
	return value, true, nil
}

// decode32 decodes a 0x-prefixed (or bare) 32-byte hex hash.
func decode32(value string) ([32]byte, error) {
	var result [32]byte
	decoded, err := hex.DecodeString(trimHexPrefix(value))
	if err != nil {
		return result, fmt.Errorf("decode 32-byte hex: %w", err)
	}
	if len(decoded) != len(result) {
		return result, fmt.Errorf("expected a 32-byte hexadecimal hash, got %d bytes", len(decoded))
	}
	copy(result[:], decoded)
	return result, nil
}

func trimHexPrefix(value string) string {
	if len(value) > 2 && value[:2] == "0x" {
		return value[2:]
	}
	return value
}

// FreeBalance reads the tenant account's free balance at the finalized head
// (System::Account, AccountData.free: the bytes after the four u32 counters).
// An absent account has no balance.
func (c *Client) FreeBalance(ctx context.Context) (uint64, error) {
	return c.freeBalanceOf(ctx, c.account)
}

// SigningFreeBalance reads the signing key's free balance at the finalized head. After a rotation the key pays
// the fees of the calls it signs, while the account holds the deposit.
func (c *Client) SigningFreeBalance(ctx context.Context) (uint64, error) {
	return c.freeBalanceOf(ctx, c.signer)
}

func (c *Client) freeBalanceOf(ctx context.Context, account [32]byte) (uint64, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	key := blockchainbridge.MapStorageKey("System", "Account", account[:])
	value, found, err := c.rpc.Storage(ctx, key, head)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, nil
	}
	if len(value) < 24 {
		return 0, errors.New("tenantclient: system account storage is shorter than its free balance")
	}
	return binary.LittleEndian.Uint64(value[16:24]), nil
}

// PendingExtrinsicIn reports whether an extrinsic with this hash (blake2_256 of
// its encoding, as the node reports it) is in the transaction pool now.
func (c *Client) PendingExtrinsicIn(ctx context.Context, hash string) (bool, error) {
	pending, err := c.rpc.PendingExtrinsics(ctx)
	if err != nil {
		return false, err
	}
	return ExtrinsicHashIn(hash, pending), nil
}

// ExtrinsicHashIn reports whether the hex hash is the blake2_256 of one of the
// hex-encoded extrinsics.
func ExtrinsicHashIn(hash string, encoded []string) bool {
	want := strings.TrimPrefix(strings.ToLower(hash), "0x")
	for _, ext := range encoded {
		raw, err := hex.DecodeString(strings.TrimPrefix(ext, "0x"))
		if err != nil {
			continue
		}
		sum := blake2b.Sum256(raw)
		if hex.EncodeToString(sum[:]) == want {
			return true
		}
	}
	return false
}
