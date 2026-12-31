// Command eventwitness is ADR-039 §9/§10's witness reference
// implementation: a small, independently-runnable process demonstrating
// that "any independent party can run one" is a real, exercisable
// capability at implementation time (ADR-039 Consequences), not merely a
// theoretical option. It requires no special relationship with a Control
// Plane beyond calling its SubscribeEvents RPC under the operator-role
// credential the stream interceptor requires (userauth.protectedStreamMethods),
// plus the mTLS client identity every other RPC in this codebase already
// requires, per AGENTS.md.
//
// It replays one subject's event history via internal/eventlog.VerifyChain
// (hash chain + signature; VerifyChainFrom when the log was pruned and the
// replay resumes at a SNAPSHOT boundary, ADR-039 §8) -- printing exactly
// what it accepted or rejected, and exiting non-zero on the first
// verification failure so this is scriptable (e.g. by a CI job or a
// monitoring cron), not merely a demo.
//
// chain_anchor verification (ADR-039 §5) runs against finalized chain state
// through EVENTWITNESS_CHAIN_RPC_URL, using the same adapter the Control Plane
// uses. Anchors that cannot be checked are reported as not verified.
//
// Deliberately out of scope for this first version, named honestly rather
// than silently assumed: persisting its
// own append-only replica to disk (ADR-039 §9's "keeps its own
// append-only copy" -- this version verifies and reports, it does not yet
// durably store what it verified), calling RecordWitnessAck back to the
// Control Plane after a successful verify (so ADR-039 §8's pruning gate
// could actually be exercised by a real, external witness rather than only
// by this package's own tests), and discovering subject_ids it has not
// seen before (SubscribeEvents is scoped to one already-known subject per
// call -- see control_plane.proto's own doc comment on why).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/openinfra/network/internal/blockchainbridge"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/pki"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "eventwitness:", err)
		os.Exit(1)
	}
}

func run() error {
	subjectType := os.Getenv("EVENTWITNESS_SUBJECT_TYPE")
	subjectID := os.Getenv("EVENTWITNESS_SUBJECT_ID")
	if subjectType == "" || subjectID == "" {
		return errors.New("EVENTWITNESS_SUBJECT_TYPE and EVENTWITNESS_SUBJECT_ID are required")
	}
	// SubscribeEvents requires an operator-granted Bearer API key
	// (userauth.protectedStreamMethods, ADR-016's role model): the
	// reference witness is exactly the kind of independently-run reader
	// the credential exists for, so it must present one -- the mTLS
	// client identity alone is no longer sufficient, by design (PR #203
	// review fix B2). Same env-var credential shape workloadctl uses.
	apiKey := os.Getenv("EVENTWITNESS_API_KEY")
	if apiKey == "" {
		return errors.New("EVENTWITNESS_API_KEY is required: SubscribeEvents rejects callers without an operator-granted Bearer API key")
	}

	callCtx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+apiKey)

	client, closeConnection, err := connect(callCtx)
	if err != nil {
		return err
	}
	defer func() { _ = closeConnection() }()

	entries, err := readHistory(callCtx, client, subjectType, subjectID)
	if err != nil {
		return err
	}

	if len(entries) == 0 {
		fmt.Println("eventwitness: no events for this subject")
		return nil
	}
	// A pruned log (ADR-039 §8) no longer starts at sequence 1: Prune
	// deletes everything before the snapshot it kept, so a catch-up from
	// since_sequence=0 receives the SNAPSHOT first. The snapshot is the
	// trust boundary -- it was gated on an independent witness ack before
	// Prune was allowed to run -- so verify its own self-consistency and
	// signature, then verify everything after it against the snapshot's
	// EventID as the chain's starting prev hash. A log that was never
	// pruned takes the genesis path below.
	trusted, err := trustedSignersFromEnv()
	if err != nil {
		return err
	}
	if err := checkTrustedSigners(entries, trusted); err != nil {
		return err
	}
	compositeKeys, checked, err := compositeKeysFromEnv()
	if err != nil {
		return err
	}
	if entries[0].EventType == "SNAPSHOT" && entries[0].Sequence > 1 {
		boundary := entries[0]
		if err := eventlog.VerifyEntryWith(boundary, compositeKeys); err != nil {
			return fmt.Errorf("REJECTED at snapshot sequence %d: %w", boundary.Sequence, err)
		}
		if err := eventlog.VerifyChainFromWith(entries[1:], boundary.Sequence+1, boundary.EventID, compositeKeys); err != nil {
			return fmt.Errorf("REJECTED in the chain after snapshot sequence %d: %w", boundary.Sequence, err)
		}
		fmt.Printf("eventwitness: verified %d events for %s/%s (resuming from pruned-log snapshot at sequence %d) -- hash chain and every signature check out\n",
			len(entries), subjectType, subjectID, boundary.Sequence)
	} else {
		if err := eventlog.VerifyChainWith(entries, compositeKeys); err != nil {
			return fmt.Errorf("REJECTED at sequence %d: %w", entries[len(entries)-1].Sequence, err)
		}
		fmt.Printf("eventwitness: verified %d events for %s/%s -- hash chain and every signature check out\n", len(entries), subjectType, subjectID)
	}
	// ADR-039 §5: each chain_anchor must be confirmed by real finalized chain
	// state. Without an endpoint, or if the chain cannot be reached, the anchors
	// are reported as NOT verified. They are never reported as a match.
	checker, err := anchorChecker(entries, os.Getenv(chainRPCEnv))
	if err != nil {
		return err
	}
	verdict, err := verifyChainAnchors(entries, checker)
	if err != nil {
		return err
	}
	fmt.Println(verdict)
	fmt.Printf("eventwitness: head event_id=%x sequence=%d\n", entries[len(entries)-1].EventID, entries[len(entries)-1].Sequence)
	reportCompositeCoverage(entries, checked)
	return nil
}

// readHistory reads one subject's whole history. One call answers a bounded
// number of events, so it asks again after the last one until none is left:
// a verdict about the first part only would read as one about the whole.
func readHistory(ctx context.Context, client controlplanev1.ControlPlaneServiceClient, subjectType, subjectID string) ([]eventlog.Entry, error) {
	var entries []eventlog.Entry
	for {
		since := uint64(0)
		if len(entries) > 0 {
			since = entries[len(entries)-1].Sequence
		}
		more, err := readEvents(ctx, client, subjectType, subjectID, since)
		if err != nil {
			return nil, err
		}
		if len(more) == 0 {
			return entries, nil
		}
		entries = append(entries, more...)
	}
}

// readEvents reads the events one call answers after since.
func readEvents(ctx context.Context, client controlplanev1.ControlPlaneServiceClient, subjectType, subjectID string, since uint64) ([]eventlog.Entry, error) {
	stream, err := client.SubscribeEvents(ctx, &controlplanev1.SubscribeEventsRequest{
		SubjectType: subjectType, SubjectId: []byte(subjectID), SinceSequence: since,
	})
	if err != nil {
		return nil, fmt.Errorf("subscribe: %w", err)
	}
	var entries []eventlog.Entry
	last := since
	for {
		response, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return nil, fmt.Errorf("receive event: %w", err)
		}
		entry, err := entryFromEnvelope(response.GetEvent())
		if err != nil {
			return nil, fmt.Errorf("decode event on the wire: %w", err)
		}
		// Confront what the server sent with what this witness
		// recomputes from the entry's own fields: the hex event_id
		// envelope field must equal the canonical recomputation, and
		// the envelope's subject must be the subject actually
		// requested -- a buggy or hostile Control Plane must not be
		// able to slip another subject's events into this replay.
		if hex.EncodeToString(entry.EventID[:]) != response.GetEvent().GetEventId() {
			return nil, fmt.Errorf("REJECTED at sequence %d: envelope event_id does not match the recomputed canonical event_id", entry.Sequence)
		}
		if string(entry.SubjectType) != subjectType || string(entry.SubjectID) != subjectID {
			return nil, fmt.Errorf("REJECTED at sequence %d: envelope subject %q/%q does not match the requested subject %q/%q",
				entry.Sequence, entry.SubjectType, entry.SubjectID, subjectType, subjectID)
		}
		// Each event comes after the last one, so the reading always moves on.
		if entry.Sequence <= last {
			return nil, fmt.Errorf("REJECTED at sequence %d: it does not come after sequence %d", entry.Sequence, last)
		}
		last = entry.Sequence
		entries = append(entries, entry)
	}
}

// trustedSignersFromEnv reads EVENTWITNESS_TRUSTED_SIGNERS, the comma-separated hex Ed25519 keys
// the witness trusts to sign this subject's events. It is required: a witness must be given its
// signers and never takes them from the log it checks, which a rewritten log could claim for itself.
func trustedSignersFromEnv() (map[[32]byte]bool, error) {
	raw := strings.TrimSpace(os.Getenv("EVENTWITNESS_TRUSTED_SIGNERS"))
	if raw == "" {
		return nil, errors.New("EVENTWITNESS_TRUSTED_SIGNERS is required: list the signer keys this witness trusts (a log is not trusted for its own signers)")
	}
	trusted := make(map[[32]byte]bool)
	for _, item := range strings.Split(raw, ",") {
		key, err := hex.DecodeString(strings.TrimSpace(item))
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("EVENTWITNESS_TRUSTED_SIGNERS: each entry must be a 32-byte hex Ed25519 key")
		}
		var k [32]byte
		copy(k[:], key)
		trusted[k] = true
	}
	return trusted, nil
}

// checkTrustedSigners refuses any entry whose signer is not one the witness was given.
func checkTrustedSigners(entries []eventlog.Entry, trusted map[[32]byte]bool) error {
	for _, entry := range entries {
		if !trusted[entry.SignerPublicKey] {
			return fmt.Errorf("REJECTED at sequence %d: the signer is not in EVENTWITNESS_TRUSTED_SIGNERS", entry.Sequence)
		}
	}
	return nil
}

// compositeKeysFromEnv reads EVENTWITNESS_COMPOSITE_KEYS, a comma-separated
// list of hex ADR-050 composite public keys (ed25519_pk || mldsa_pk) the
// witness trusts as signers. Empty means composite signatures are not checked
// (legacy verification only); the second result says whether any key was set.
func compositeKeysFromEnv() (eventlog.CompositeKeys, bool, error) {
	raw := strings.TrimSpace(os.Getenv("EVENTWITNESS_COMPOSITE_KEYS"))
	if raw == "" {
		return nil, false, nil
	}
	var keys [][]byte
	for _, item := range strings.Split(raw, ",") {
		key, err := hex.DecodeString(strings.TrimSpace(item))
		if err != nil {
			return nil, false, fmt.Errorf("EVENTWITNESS_COMPOSITE_KEYS: %w", err)
		}
		keys = append(keys, key)
	}
	resolver, err := eventlog.CompositeKeysFromList(keys...)
	if err != nil {
		return nil, false, fmt.Errorf("EVENTWITNESS_COMPOSITE_KEYS: %w", err)
	}
	return resolver, true, nil
}

// reportCompositeCoverage tells the operator how many verified entries carried
// a composite signature, and whether it was actually checked -- so a witness
// configured without composite keys never looks like it verified them.
func reportCompositeCoverage(entries []eventlog.Entry, checked bool) {
	withComposite := 0
	for _, entry := range entries {
		if len(entry.CompositeSignature) > 0 {
			withComposite++
		}
	}
	switch {
	case withComposite == 0:
		fmt.Println("eventwitness: no entry carries an ADR-050 composite signature (legacy Ed25519 log)")
	case checked:
		fmt.Printf("eventwitness: %d of %d entries carry a composite signature, verified against EVENTWITNESS_COMPOSITE_KEYS (a signer with no listed key was not checked)\n", withComposite, len(entries))
	default:
		fmt.Printf("eventwitness: %d of %d entries carry a composite signature that was NOT checked (set EVENTWITNESS_COMPOSITE_KEYS)\n", withComposite, len(entries))
	}
}

func entryFromEnvelope(envelope *sharedv1.EventEnvelope) (eventlog.Entry, error) {
	if envelope == nil {
		return eventlog.Entry{}, errors.New("nil event envelope")
	}
	if len(envelope.GetPrevEventHash()) != 32 || len(envelope.GetPayloadHash()) != 32 || len(envelope.GetSignerPublicKey()) != 32 || len(envelope.GetSignatureBytes()) != 64 {
		return eventlog.Entry{}, errors.New("event envelope has a malformed hash/key/signature length")
	}
	entry := eventlog.Entry{
		SubjectType: eventlog.SubjectType(envelope.GetSubjectType()),
		SubjectID:   envelope.GetSubjectId(),
		Sequence:    envelope.GetSequence(),
		EventType:   envelope.GetEventType(),
		Payload:     envelope.GetPayload(),
		RecordedAt:  envelope.GetTimestamp().AsTime(),
	}
	copy(entry.PrevEventHash[:], envelope.GetPrevEventHash())
	copy(entry.PayloadHash[:], envelope.GetPayloadHash())
	copy(entry.SignerPublicKey[:], envelope.GetSignerPublicKey())
	copy(entry.Signature[:], envelope.GetSignatureBytes())
	entry.CompositeSignature = envelope.GetCompositeSignature()
	entry.EventID = eventlog.EventID(entry.SubjectType, entry.SubjectID, entry.Sequence, entry.PrevEventHash, entry.EventType, entry.PayloadHash)
	if anchor := envelope.GetChainAnchor(); anchor != nil && len(anchor.GetBlockHash()) == 32 {
		chainAnchor := &eventlog.ChainAnchor{LeaseID: anchor.GetLeaseId()}
		copy(chainAnchor.BlockHash[:], anchor.GetBlockHash())
		entry.ChainAnchor = chainAnchor
	}
	return entry, nil
}

// connect mirrors cmd/workloadctl's own connect(): the same mTLS client
// identity env vars every other purpose-built Go client tool in this repo
// already uses (see workloadctl's header comment for why a small,
// purpose-built binary against the generated types, not grpcurl, is this
// codebase's established convention -- the server does not register
// reflection).
func connect(ctx context.Context) (controlplanev1.ControlPlaneServiceClient, func() error, error) {
	certFile := os.Getenv("TLS_CERT_FILE")
	keyFile := os.Getenv("TLS_KEY_FILE")
	caFile := os.Getenv("TLS_CA_FILE")
	serverName := os.Getenv("TLS_SERVER_NAME")
	if certFile == "" || keyFile == "" || caFile == "" || serverName == "" {
		return nil, nil, errors.New("TLS_CERT_FILE, TLS_KEY_FILE, TLS_CA_FILE, and TLS_SERVER_NAME are required")
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load client identity: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, nil, errors.New("CA file contains no certificate")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, RootCAs: pool, ServerName: serverName, CurvePreferences: pki.CurvePreferences(), VerifyConnection: pki.RequireEd25519Leaf}

	address := os.Getenv("CONTROL_PLANE_GRPC_ADDR")
	if address == "" {
		address = "127.0.0.1:50051"
	}
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	connection, err := grpc.DialContext(dialCtx, address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)), grpc.WithBlock())
	if err != nil {
		return nil, nil, fmt.Errorf("connect Control Plane: %w", err)
	}
	return controlplanev1.NewControlPlaneServiceClient(connection), connection.Close, nil
}

// chainRPCEnv names the Substrate RPC endpoint the witness checks anchors against.
const chainRPCEnv = "EVENTWITNESS_CHAIN_RPC_URL"

// anchorChecker builds the production chain-anchor checker when an entry
// carries an anchor. With no anchors it returns nil: a pre-lease history
// has nothing to check. With anchors and no endpoint it fails, so the witness
// cannot report a match it never checked.
func anchorChecker(entries []eventlog.Entry, endpoint string) (eventlog.ChainAnchorChecker, error) {
	anchored := false
	for _, entry := range entries {
		if entry.ChainAnchor != nil {
			anchored = true
			break
		}
	}
	if !anchored {
		return nil, nil
	}
	if endpoint == "" {
		return nil, fmt.Errorf("chain anchors NOT VERIFIED: %s is not set, so no finalized chain state can confirm them", chainRPCEnv)
	}
	client, err := blockchainbridge.NewRPCClient(endpoint, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("chain anchors NOT VERIFIED: %w", err)
	}
	return blockchainbridge.NewChainAnchorVerifier(client), nil
}

// requiresAnchor reports whether an entry must carry a chain anchor. The
// provider-attested class always does (ADR-039 Amendment 1: each attestation
// names a lease). A workload's events carry one from LEASE_PENDING onward
// (ADR-039 §5), so the caller passes the first LEASE_PENDING sequence.
func requiresAnchor(entry eventlog.Entry, firstLeasePending uint64, hasLeasePending bool) bool {
	if entry.SubjectType == eventlog.SubjectProviderAttested {
		return true
	}
	return entry.SubjectType == eventlog.SubjectWorkloadLifecycle && hasLeasePending && entry.Sequence >= firstLeasePending
}

// missingRequiredAnchors counts entries that must carry an anchor and do not.
func missingRequiredAnchors(entries []eventlog.Entry) int {
	var firstLeasePending uint64
	hasLeasePending := false
	for _, entry := range entries {
		if entry.SubjectType == eventlog.SubjectWorkloadLifecycle && entry.EventType == "LEASE_PENDING" {
			firstLeasePending = entry.Sequence
			hasLeasePending = true
			break
		}
	}
	missing := 0
	for _, entry := range entries {
		if entry.ChainAnchor == nil && requiresAnchor(entry, firstLeasePending, hasLeasePending) {
			missing++
		}
	}
	return missing
}

// verifyChainAnchors returns the verdict line for the anchors in a history. A
// history with no anchors at all gets an explicit third result, not silence. A
// history where an entry that must carry an anchor has none is NOT VERIFIED. A
// nil checker is only valid when there are no anchors.
func verifyChainAnchors(entries []eventlog.Entry, checker eventlog.ChainAnchorChecker) (string, error) {
	if missing := missingRequiredAnchors(entries); missing > 0 {
		return "", fmt.Errorf("REJECTED: %d entr(y/ies) that must carry a chain anchor have none: chain anchors NOT VERIFIED", missing)
	}
	anchored := false
	for _, entry := range entries {
		if entry.ChainAnchor != nil {
			anchored = true
			break
		}
	}
	if !anchored {
		return "eventwitness: no chain anchor: not confirmed by the chain", nil
	}
	if checker == nil {
		return "", fmt.Errorf("chain anchors NOT VERIFIED: %s is not set", chainRPCEnv)
	}
	if err := eventlog.VerifyChainAnchors(entries, checker); err != nil {
		return "", fmt.Errorf("REJECTED: chain anchors NOT VERIFIED against finalized chain state: %w", err)
	}
	return "eventwitness: chain anchors verified against finalized chain state", nil
}
