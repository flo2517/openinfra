package tenantclient

// The submission flow (ADR-045 §3's steps 1-4, end to end): spec -> hash ->
// signed schedule_workload -> wait for the finalized decision -> read the
// provider's key -> seal -> deliver to the locators. This is what
// cmd/tenantctl runs; it lives here so the loopback integration tests can
// drive the whole flow against a fake chain + fake mailboxes.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
)

// SubmitOptions is one submission's inputs.
type SubmitOptions struct {
	// Spec is the workload's deploy-relevant fields.
	Spec SpecInputs
	// Salt is the spec's 32-byte hiding salt (generated when empty).
	Salt []byte
	// Params carries the scheduling arguments (profile, requirements,
	// constraints, duration, locators). SpecHash is filled from the spec.
	Params ScheduleParams
	// WaitTimeout / PollInterval bound the finalized-decision wait.
	WaitTimeout  time.Duration
	PollInterval time.Duration
	// NoDeliver seals the envelope but skips the PUTs (the E2E mismatch row
	// needs the lease scheduled + the envelope in hand WITHOUT the mailbox
	// holding it: the suite then PUTs a DIFFERENT spec's envelope, and the
	// Agent must refuse it by hash). The scheduling decision, the key read
	// and the seal all still run; result.Locators stays empty.
	NoDeliver bool
	// HTTPClient is the mailbox PUT transport (the default client when nil).
	HTTPClient *http.Client
	// LocatorClients gives a locator its own client (an https mailbox verified against its certificate).
	LocatorClients map[string]*http.Client
	// CheckProvider, when set, is asked about the provider the chain chose, before the spec is sealed for it.
	// The chain chooses, so it can differ from the provider the caller checked before the request. An error
	// stops the flow with ErrProviderRefused: the lease exists and nothing is delivered.
	CheckProvider func(ctx context.Context, provider [32]byte) error
	// BeforeDelivery, when set, runs after CheckProvider and before the provider's encryption key is read and the
	// spec is sealed. A managed database uses it to make its epoch record final first (ADR-076), so the Agent never
	// meets a database without a record. An error stops the flow: the lease exists and nothing is delivered.
	BeforeDelivery func(ctx context.Context, leaseID uint64, lease FinalizedLease) error
}

// ErrProviderRefused is returned when CheckProvider refuses the provider the chain chose.
var ErrProviderRefused = errors.New("tenantclient: the provider the chain chose is refused, so nothing is delivered to it")

// LocatorResult is one delivery locator's outcome.
type LocatorResult struct {
	Locator string
	// StatusCode is the mailbox's HTTP answer (0 when the request never
	// completed).
	StatusCode int
	// Err is the transport-level failure, when any.
	Err error
}

// OK reports whether the locator's outcome means the envelope is held
// there: 200 (accepted now) or 409 (already held -- a retry after a partial
// delivery finds the first locator's copy; the mailbox holds one envelope
// per lease by design).
func (r LocatorResult) OK() bool {
	return r.Err == nil && (r.StatusCode == http.StatusOK || r.StatusCode == http.StatusConflict)
}

// SubmitResult is one submission's outcomes.
type SubmitResult struct {
	SpecBytes []byte
	SpecHash  [32]byte
	LeaseID   uint64
	Provider  [32]byte
	// Envelope is the sealed spec envelope (what the mailboxes hold).
	Envelope []byte
	// Signature is the consumer's PutEnvelope signature for the envelope
	// (ADR-045 Amendment 1's wire shape: scheme tag ++ 64 bytes) -- the
	// same signature rides every locator's PUT (one signing, many
	// locators). Set even in NoDeliver mode (the envelope is signed
	// whatever happens to the PUTs).
	Signature []byte
	// Locators are the per-locator delivery outcomes, in the request order.
	Locators []LocatorResult
}

// DeliveryComplete reports whether every locator holds the envelope.
func (r SubmitResult) DeliveryComplete() bool {
	for _, locator := range r.Locators {
		if !locator.OK() {
			return false
		}
	}
	return true
}

// Submit runs ADR-045 §3's flow against `c`'s chain. Every failure is a
// named refusal; the steps that already landed are reported in the error
// (a scheduling decision that exists but a delivery that failed is NOT a
// silent partial success).
func Submit(ctx context.Context, c *Client, opts SubmitOptions) (SubmitResult, error) {
	var result SubmitResult

	// -- The runtime pin: the call vocabulary + storage layouts this client
	// encodes/reads against are valid for exactly one runtime (package doc).
	if err := c.EnsureVersion(ctx); err != nil {
		return result, err
	}

	// A key rotated in for another account orders for that account (ADR-045 Amendment 12): the mailboxes take
	// its envelopes under the key in force, so the order is no longer refused here.
	if err := c.ActForItsAccount(ctx); err != nil {
		return result, err
	}

	// -- Step 0: the spec's limits are checked once, before anything is signed.
	if err := ValidateSpecLimits(opts.Spec); err != nil {
		return result, err
	}

	// -- Step 1: the spec, its commitment, and the signed request.
	if len(opts.Params.DeliveryLocators) == 0 {
		return result, errors.New("tenantclient: at least one delivery locator is required (ADR-045 §4: the Agent polls the lease's locators)")
	}
	if len(opts.Params.DeliveryLocators) > MaxDeliveryLocators {
		return result, ErrTooManyLocators
	}
	specBytes, err := BuildSpecBytes(opts.Spec, opts.Salt)
	if err != nil {
		return result, err
	}
	result.SpecBytes = specBytes
	result.SpecHash, err = SpecHash(specBytes)
	if err != nil {
		return result, err
	}
	opts.Params.SpecHash = result.SpecHash

	call, err := EncodeScheduleWorkloadCall(opts.Params)
	if err != nil {
		return result, err
	}
	genesis, err := c.signingGenesis(ctx)
	if err != nil {
		return result, err
	}
	// An order the chain has already placed is resumed without a second signature or fee.
	leaseID, consumer, placed, err := c.ScheduledWorkload(ctx, result.SpecHash)
	if err != nil {
		return result, err
	}
	if !placed {
		leaseID, consumer, err = c.placeOrder(ctx, call, result.SpecHash, genesis, opts)
		if err != nil {
			return result, err
		}
	}
	if consumer != c.Account() {
		return result, fmt.Errorf("%w: the lease names %x, this client's account is %x",
			ErrConsumerMismatch, consumer, c.Account())
	}
	result.LeaseID = leaseID

	// -- The finalized lease: the provider to seal to + the commitment
	// sanity check (the lease's resource_hash IS the spec hash the chain
	// stored -- a mismatch means the chain's state and this request disagree;
	// refusing, never proceeding).
	lease, found, err := c.Lease(ctx, leaseID)
	if err != nil {
		return result, err
	}
	if !found {
		return result, fmt.Errorf("lease %d does not exist at the finalized head (the decision recorded it; a read that cannot find it is a refusal, never a guess)", leaseID)
	}
	if lease.ResourceHash != result.SpecHash {
		return result, fmt.Errorf("%w: lease %d carries %x, this request committed %x",
			ErrSpecHashMismatch, leaseID, lease.ResourceHash, result.SpecHash)
	}
	if err := refuseEndedLease(lease, leaseID); err != nil {
		return result, err
	}
	result.Provider = lease.Provider
	if opts.CheckProvider != nil {
		if err := opts.CheckProvider(ctx, lease.Provider); err != nil {
			return result, fmt.Errorf("%w: provider %x (lease %d): %w", ErrProviderRefused, lease.Provider, leaseID, err)
		}
	}

	if opts.BeforeDelivery != nil {
		if err := opts.BeforeDelivery(ctx, leaseID, lease); err != nil {
			return result, err
		}
	}

	// -- Step 3: the provider's published encryption key (absence = not
	// eligible for v2 -- ADR-045 §3; a loud failure, never a fallback).
	encryptionKey, found, err := c.EncryptionKey(ctx, lease.Provider)
	if err != nil {
		return result, err
	}
	if !found {
		return result, fmt.Errorf("%w: provider %x (lease %d)", ErrNoEncryptionKey, lease.Provider, leaseID)
	}
	publicKey, err := hybridkem.NewPublicKey(encryptionKey)
	if err != nil {
		return result, fmt.Errorf("the provider's published encryption key is malformed: %w", err)
	}

	// -- Step 4: seal under the bound info, sign for PutEnvelope (ADR-045
	// Amendment 1: the mailbox accepts only a signature by the lease's
	// `consumer` -- this client's account IS the consumer, checked above),
	// deliver to every locator with the SAME signature (the message binds
	// genesis + lease_id + the envelope's hash; one signing, many locators).
	info := hybridkem.EnvelopeInfo(genesis, leaseID)
	envelope, err := hybridkem.Seal(publicKey, info, specBytes)
	if err != nil {
		return result, fmt.Errorf("seal the spec envelope: %w", err)
	}
	result.Envelope = envelope
	result.Signature = c.SignEnvelope(genesis, leaseID, envelope)

	if opts.NoDeliver {
		return result, nil
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	for _, locator := range opts.Params.DeliveryLocators {
		locatorResult := LocatorResult{Locator: locator}
		client := httpClient
		if own := opts.LocatorClients[locator]; own != nil {
			client = own
		}
		locatorResult.StatusCode, locatorResult.Err = PutEnvelope(ctx, client, locator, leaseID, envelope, result.Signature)
		result.Locators = append(result.Locators, locatorResult)
	}
	return result, nil
}

// placeOrder signs and submits a schedule_workload call, then waits for the finalized decision.
func (c *Client) placeOrder(ctx context.Context, call []byte, specHash, genesis [32]byte, opts SubmitOptions) (leaseID uint64, consumer [32]byte, err error) {
	if err := c.checkOrderBalance(ctx, RequiredOrderBalance(len(opts.Params.DeliveryLocators))); err != nil {
		return 0, consumer, err
	}
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return 0, consumer, err
	}
	nonce, err := c.AccountNonce(ctx)
	if err != nil {
		return 0, consumer, err
	}
	// The finalized head before the submit: the extrinsic can only land after it.
	startBlock, err := blockchainbridge.FinalizedEraAnchor(ctx, c.rpc)
	if err != nil {
		return 0, consumer, fmt.Errorf("read the finalized head before the submit: %w", err)
	}
	submitted, err := c.SignAndSubmit(ctx, call, nonce, version, genesis)
	if err != nil {
		return 0, consumer, fmt.Errorf("submit schedule_workload: %w", err)
	}

	// -- Step 2: the finalized decision (the evidence is the finalized
	// index, never the relay's acknowledgement).
	timeout := opts.WaitTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = time.Second
	}
	leaseID, consumer, err = c.WaitForScheduledWorkload(ctx, specHash, timeout, poll)
	if errors.Is(err, ErrTimedOut) {
		if reason := c.refusalReason(ctx, submitted, startBlock.Number); reason != "" {
			// Read the order once more: an order that is placed is never called refused, or the customer would
			// order and pay twice.
			placedLease, placedFor, placed, readErr := c.ScheduledWorkload(ctx, specHash)
			if readErr == nil && !placed {
				return 0, consumer, errors.New(RefusalMessage(reason))
			}
			if readErr == nil {
				leaseID, consumer, err = placedLease, placedFor, nil
			}
		}
	}
	if err != nil {
		return 0, consumer, fmt.Errorf("wait for the scheduling decision: %w (the request was submitted; re-running with the SAME spec bytes is the same request -- ADR-038 §2's idempotency returns the same decision)", err)
	}
	return leaseID, consumer, nil
}

// PutEnvelope PUTs an envelope to one mailbox locator (ADR-045 §4's
// PutEnvelope), carrying the consumer's signature in the
// X-OpenInfra-Consumer-Signature header (ADR-045 Amendment 1: the mailbox
// refuses any envelope the lease's consumer has not signed). The locator is
// the base URL the tenant named; the path is the mailbox's fixed surface.
// Returns the mailbox's HTTP status (the caller decides what each means --
// Submit treats 200 and 409 as delivered; cmd/tenantctl's put-envelope
// reports it).
func PutEnvelope(ctx context.Context, client *http.Client, locator string, leaseID uint64, envelope, signature []byte) (int, error) {
	base := strings.TrimRight(locator, "/")
	url := fmt.Sprintf("%s/envelopes/%d", base, leaseID)
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(envelope))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set(envelopesig.SignatureHeader, hex.EncodeToString(signature))
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	// Drain + close (the mailbox's error bodies are small text).
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode, nil
}

// refuseEndedLease refuses to deliver an envelope to a lease that has ended. A mailbox answers 409 for such a lease
// too, so the 409 would read as delivered while nothing runs.
func refuseEndedLease(lease FinalizedLease, leaseID uint64) error {
	if lease.State == LeaseStateCompleted || lease.State == 3 || lease.State == 4 {
		return fmt.Errorf("%w: lease %d (state %d) has ended, so nothing is delivered to it and nothing is sent", ErrLeaseEnded, leaseID, lease.State)
	}
	return nil
}
