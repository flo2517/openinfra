package providerjoin

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/pki"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ProviderEventSink is SubmitProviderEvent's write dependency (ADR-039 §3,
// issue #339). eventlog.PostgresRepository.SubmitProviderSigned implements
// it. Optional, like EventExporter: when unset, SubmitProviderEvent fails
// loudly with Unavailable instead of silently dropping a provider's entry.
type ProviderEventSink interface {
	SubmitProviderSigned(ctx context.Context, providerID string, entry eventlog.Entry, expectedSigner [32]byte) error
}

// SetProviderEventSink enables SubmitProviderEvent. See ProviderEventSink.
func (s *Service) SetProviderEventSink(sink ProviderEventSink) { s.providerEvents = sink }

// ProviderHeadSource is GetProviderSubjectHead's read dependency.
// eventlog.PostgresRepository.LatestEntry implements it. Optional, like the
// sink: when unset the RPC fails with Unavailable.
type ProviderHeadSource interface {
	LatestEntry(ctx context.Context, subjectType eventlog.SubjectType, subjectID []byte) (eventlog.Entry, bool, error)
}

// SetProviderHeadSource enables GetProviderSubjectHead. See ProviderHeadSource.
func (s *Service) SetProviderHeadSource(source ProviderHeadSource) { s.providerHeads = source }

// GetProviderSubjectHead returns the stored head of one of the caller's own
// PROVIDER_ATTESTED subjects. The caller is the identity on its verified mTLS
// certificate, and the request must name that same provider. The subject must
// be "<caller>:<workload>", so no other provider's chain is ever read. The
// call is read-only: it stores nothing and signs nothing.
func (s *Service) GetProviderSubjectHead(ctx context.Context, request *controlplanev1.GetProviderSubjectHeadRequest) (*controlplanev1.GetProviderSubjectHeadResponse, error) {
	if s.providerHeads == nil {
		return nil, status.Error(codes.Unavailable, "provider head lookup is unavailable")
	}
	if s.ca == nil {
		return nil, status.Error(codes.Unavailable, "certificate identity is unavailable")
	}
	peerProviderID, _, chainVerified, ok := pki.PeerIdentity(ctx, s.ca)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no client certificate identity on this connection")
	}
	if !chainVerified {
		return nil, status.Error(codes.Unauthenticated, "head lookup requires a connection authenticated with a previously issued leaf certificate")
	}
	if request.GetProviderId() != peerProviderID {
		return nil, status.Error(codes.Unauthenticated, "provider_id does not match this connection's certificate identity")
	}
	if request.GetSubjectType() != string(eventlog.SubjectProviderAttested) {
		return nil, status.Error(codes.InvalidArgument, "only PROVIDER_ATTESTED subjects have a head for an Agent to read")
	}
	if !strings.HasPrefix(string(request.GetSubjectId()), peerProviderID+":") {
		return nil, status.Error(codes.PermissionDenied, "the subject is not one of this provider's attestation chains")
	}
	entry, found, err := s.providerHeads.LatestEntry(ctx, eventlog.SubjectProviderAttested, request.GetSubjectId())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read the subject head: %v", err)
	}
	if !found {
		return &controlplanev1.GetProviderSubjectHeadResponse{Found: false}, nil
	}
	return &controlplanev1.GetProviderSubjectHeadResponse{Found: true, Envelope: entryToEnvelope(entry)}, nil
}

// SubmitProviderEvent accepts one event log entry that a Provider Agent
// signed with its own identity key. The calling provider is the identity on
// the verified mTLS client certificate (pki.PeerIdentity), the same binding
// RenewCertificate uses. The request body must name that same provider, and
// a mismatch is refused. The expected signer is that provider's registered
// key, read from the registry. It is never taken from the envelope. The
// entry is then checked for subject ownership, signature, and hash chain by
// the sink, which never signs anything itself.
func (s *Service) SubmitProviderEvent(ctx context.Context, request *controlplanev1.SubmitProviderEventRequest) (*controlplanev1.SubmitProviderEventResponse, error) {
	if s.providerEvents == nil {
		return nil, status.Error(codes.Unavailable, "provider event ingest is unavailable")
	}
	if s.ca == nil {
		return nil, status.Error(codes.Unavailable, "certificate identity is unavailable")
	}
	peerProviderID, _, chainVerified, ok := pki.PeerIdentity(ctx, s.ca)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no client certificate identity on this connection")
	}
	if !chainVerified {
		return nil, status.Error(codes.Unauthenticated, "event submission requires a connection authenticated with a previously issued leaf certificate")
	}
	if request.GetProviderId() != peerProviderID {
		return nil, status.Error(codes.Unauthenticated, "provider_id does not match this connection's certificate identity")
	}
	entry, err := envelopeToEntry(request.GetEnvelope())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, submitEventTimeout)
	defer cancel()
	// The key in force is checked by the event log below, against the signer of the entry. A signer that is not the
	// key in force is refused there, so this lookup only needs the identity and the refresh it may cause.
	identity, _, err := s.identityWithRefresh(ctx, peerProviderID, func(publicKey []byte) bool {
		return bytes.Equal(publicKey, entry.SignerPublicKey[:])
	})
	if err != nil {
		return nil, repositoryError(err)
	}
	if identity.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		return nil, status.Error(codes.FailedPrecondition, "provider is not active")
	}
	if len(identity.PublicKey) != len(entry.SignerPublicKey) {
		return nil, status.Error(codes.Internal, "registered provider key has an unexpected length")
	}
	var expectedSigner [32]byte
	copy(expectedSigner[:], identity.PublicKey)
	if err := s.providerEvents.SubmitProviderSigned(ctx, peerProviderID, entry, expectedSigner); err != nil {
		// ER2: a sequence already held by a different entry has its own code,
		// so an Agent can tell it apart from an ordinary refusal.
		if errors.Is(err, eventlog.ErrSequenceTaken) {
			return nil, status.Error(codes.AlreadyExists, err.Error())
		}
		var rejected *eventlog.ErrRejected
		if errors.As(err, &rejected) {
			return nil, status.Error(codes.FailedPrecondition, rejected.Error())
		}
		if errors.Is(err, eventlog.ErrAnchorCheckUnavailable) {
			return nil, status.Error(codes.Unavailable, err.Error())
		}
		return nil, status.Errorf(codes.Internal, "append provider event: %v", err)
	}
	return &controlplanev1.SubmitProviderEventResponse{EventId: hex.EncodeToString(entry.EventID[:])}, nil
}

const (
	// submitEventTimeout bounds one submission, whatever deadline its caller set or left out.
	submitEventTimeout = 30 * time.Second
	// The longest names an entry may carry. A subject is "<provider id>:<workload id or commitment>".
	maxEventSubjectBytes = 256
	maxEventNameBytes    = 64
)

// envelopeToEntry is the inverse of entryToEnvelope (subscribeevents.go)
// for the fields an Agent must supply. It fails closed on any wrong length
// or malformed value. It does not verify the signature or hash chain. The
// sink does that against the registered key.
func envelopeToEntry(envelope *sharedv1.EventEnvelope) (eventlog.Entry, error) {
	var entry eventlog.Entry
	if envelope == nil {
		return entry, errors.New("envelope is required")
	}
	eventID, err := hex.DecodeString(envelope.GetEventId())
	if err != nil || len(eventID) != len(entry.EventID) {
		return entry, errors.New("event_id must be 32 bytes of hex")
	}
	copy(entry.EventID[:], eventID)
	entry.SubjectType = eventlog.SubjectType(envelope.GetSubjectType())
	if entry.SubjectType == "" || len(envelope.GetSubjectId()) == 0 {
		return entry, errors.New("subject_type and subject_id are required")
	}
	if len(envelope.GetSubjectId()) > maxEventSubjectBytes || len(envelope.GetSubjectType()) > maxEventNameBytes || len(envelope.GetEventType()) > maxEventNameBytes {
		return entry, errors.New("subject_id, subject_type or event_type is too long")
	}
	entry.SubjectID = append([]byte(nil), envelope.GetSubjectId()...)
	if envelope.GetSequence() == 0 {
		return entry, errors.New("sequence must start at 1")
	}
	entry.Sequence = envelope.GetSequence()
	if err := copyFixed(entry.PrevEventHash[:], envelope.GetPrevEventHash(), "prev_event_hash"); err != nil {
		return entry, err
	}
	entry.EventType = envelope.GetEventType()
	entry.Payload = append([]byte(nil), envelope.GetPayload()...)
	if err := copyFixed(entry.PayloadHash[:], envelope.GetPayloadHash(), "payload_hash"); err != nil {
		return entry, err
	}
	if anchor := envelope.GetChainAnchor(); anchor != nil {
		var blockHash [32]byte
		if err := copyFixed(blockHash[:], anchor.GetBlockHash(), "chain_anchor.block_hash"); err != nil {
			return entry, err
		}
		entry.ChainAnchor = &eventlog.ChainAnchor{LeaseID: anchor.GetLeaseId(), BlockHash: blockHash}
	}
	if err := copyFixed(entry.SignerPublicKey[:], envelope.GetSignerPublicKey(), "signer_public_key"); err != nil {
		return entry, err
	}
	if len(envelope.GetSignatureBytes()) != len(entry.Signature) {
		return entry, errors.New("signature_bytes must be 64 bytes")
	}
	copy(entry.Signature[:], envelope.GetSignatureBytes())
	return entry, nil
}

func copyFixed(dst []byte, src []byte, field string) error {
	if len(src) != len(dst) {
		return fmt.Errorf("%s must be exactly %d bytes", field, len(dst))
	}
	copy(dst, src)
	return nil
}
