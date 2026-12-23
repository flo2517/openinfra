package mailbox

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"

	meshv1 "github.com/openinfra/network/protocol/generated/go/mesh/v1"
	"google.golang.org/protobuf/proto"
)

const (
	peerRecordsPathBase = "/peer-records/"
	// ProviderSignatureHeader and BlockHeader authorize a fetch.
	ProviderSignatureHeader = "X-OpenInfra-Provider-Signature"
	BlockHeader             = "X-OpenInfra-Block"
)

// EnablePeerRecords serves the peer record route. Call it before Handler.
func (s *Server) EnablePeerRecords(mesh MeshValidator, maxRecipients int) {
	s.mesh, s.peers = mesh, NewPeerRecordStore(maxRecipients)
}

func (s *Server) peerRecords(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, peerRecordsPathBase), "/")
	ids := make([]uint64, len(parts))
	for i, part := range parts {
		id, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, ErrBadLeaseID.Error())
			return
		}
		ids[i] = id
	}
	switch {
	case len(ids) == 2 && r.Method == http.MethodPut:
		s.putPeerRecord(w, r, ids[0], ids[1])
	case len(ids) == 1 && r.Method == http.MethodGet:
		s.getPeerRecords(w, r, ids[0])
	default:
		writeError(w, http.StatusMethodNotAllowed, "PUT /peer-records/{recipient}/{sender} or GET /peer-records/{recipient}")
	}
}

// peerChainError answers 503: nothing is taken or served on a chain that
// cannot be read.
func (s *Server) peerChainError(w http.ResponseWriter, leaseID uint64, err error) {
	s.log.Warn("peer record validation failed (chain unavailable); refusing", "lease_id", leaseID, "err", err)
	writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
}

// liveLease returns the lease's facts, or answers why there are none.
func (s *Server) liveLease(ctx context.Context, w http.ResponseWriter, leaseID uint64) (LeaseFacts, bool) {
	facts, exists, err := s.validator.Lease(ctx, leaseID)
	switch {
	case err != nil:
		s.peerChainError(w, leaseID, err)
	case !exists:
		writeError(w, http.StatusNotFound, ErrUnknownLease.Error())
	case facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired:
		s.peers.forget(leaseID)
		writeError(w, http.StatusGone, ErrLeaseTerminal.Error())
	default:
		return facts, true
	}
	return LeaseFacts{}, false
}

// decodePeerRecord parses a record and checks every fixed width.
func decodePeerRecord(body []byte) (*meshv1.PeerRecord, error) {
	record := &meshv1.PeerRecord{}
	if err := proto.Unmarshal(body, record); err != nil {
		return nil, errors.New("mailbox: not a peer record")
	}
	for _, field := range [][]byte{record.Consumer, record.NetworkTag, record.WgPublicKey, record.RecipientWgPublicKey} {
		if len(field) != 32 {
			return nil, errors.New("mailbox: a peer record field is not 32 bytes")
		}
	}
	return record, nil
}

// inNetwork reports whether the lease is a member of the record's network
// under the key the record names.
func (s *Server) inNetwork(ctx context.Context, leaseID uint64, record *meshv1.PeerRecord, key []byte) (bool, error) {
	membership, exists, err := s.mesh.Membership(ctx, leaseID)
	if err != nil || !exists {
		return false, err
	}
	return string(membership.Consumer[:]) == string(record.Consumer) &&
		string(membership.NetworkTag[:]) == string(record.NetworkTag) &&
		string(membership.WgPublicKey) == string(key), nil
}

func (s *Server) putPeerRecord(w http.ResponseWriter, r *http.Request, recipient, sender uint64) {
	body, err := readBoundedBody(r, MaxPeerRecordBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	record, err := decodePeerRecord(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if record.SenderLeaseId != sender || record.RecipientLeaseId != recipient || sender == recipient {
		writeError(w, http.StatusBadRequest, "mailbox: the record does not name the leases of the path")
		return
	}
	senderLease, ok := s.liveLease(r.Context(), w, sender)
	if !ok {
		return
	}
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.peerChainError(w, sender, err)
		return
	}
	signer, err := s.mesh.PresentKey(r.Context(), senderLease.Provider)
	if err != nil {
		s.peerChainError(w, sender, err)
		return
	}
	if !verifyProvider(signer, peerRecordSignedMessage(genesis, record), record.Signature) {
		writeError(w, http.StatusForbidden, "mailbox: not signed by the sender lease's provider")
		return
	}
	finalized, err := s.validator.FinalizedBlock(r.Context())
	if err != nil {
		s.peerChainError(w, sender, err)
		return
	}
	// The sequence is held below the deadline, and the deadline near the head,
	// so that no record can leave a floor the next ones cannot pass.
	if record.DeadlineBlock <= finalized || record.DeadlineBlock > finalized+maxPeerValidityBlocks ||
		record.Sequence > record.DeadlineBlock {
		writeError(w, http.StatusUnprocessableEntity, "mailbox: the record's deadline or sequence is out of bounds")
		return
	}
	if _, ok := s.liveLease(r.Context(), w, recipient); !ok {
		return
	}
	for _, member := range []struct {
		leaseID uint64
		key     []byte
	}{{sender, record.WgPublicKey}, {recipient, record.RecipientWgPublicKey}} {
		in, err := s.inNetwork(r.Context(), member.leaseID, record, member.key)
		if err != nil {
			s.peerChainError(w, member.leaseID, err)
			return
		}
		if !in {
			writeError(w, http.StatusForbidden, "mailbox: the leases are not members of the record's network under its keys")
			return
		}
	}
	held := heldPeerRecord{
		sequence: record.Sequence,
		deadline: record.DeadlineBlock,
		provider: senderLease.Provider,
		signer:   signer,
		bytes:    body,
	}
	if err := s.peers.put(recipient, sender, finalized, held); err != nil {
		status := http.StatusConflict
		if errors.Is(err, ErrStoreFull) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

// current returns the records still valid for a recipient, dropping those that
// expired or whose sender has since changed its key.
func (s *Server) current(ctx context.Context, recipient, finalized uint64) ([][]byte, error) {
	records := [][]byte{}
	for _, record := range s.peers.list(recipient) {
		if record.deadline <= finalized {
			s.peers.drop(recipient, record)
			continue
		}
		present, err := s.mesh.PresentKey(ctx, record.provider)
		if err != nil {
			return nil, err
		}
		if present != record.signer {
			s.peers.drop(recipient, record)
			continue
		}
		records = append(records, record.bytes)
	}
	return records, nil
}

func (s *Server) getPeerRecords(w http.ResponseWriter, r *http.Request, recipient uint64) {
	block, blockErr := strconv.ParseUint(r.Header.Get(BlockHeader), 10, 64)
	signature, signatureErr := hex.DecodeString(r.Header.Get(ProviderSignatureHeader))
	if blockErr != nil || signatureErr != nil || len(signature) != 64 {
		writeError(w, http.StatusBadRequest, "mailbox: a fetch carries a block number and the provider's signature")
		return
	}
	lease, ok := s.liveLease(r.Context(), w, recipient)
	if !ok {
		return
	}
	finalized, err := s.validator.FinalizedBlock(r.Context())
	if err != nil {
		s.peerChainError(w, recipient, err)
		return
	}
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.peerChainError(w, recipient, err)
		return
	}
	key, err := s.mesh.PresentKey(r.Context(), lease.Provider)
	if err != nil {
		s.peerChainError(w, recipient, err)
		return
	}
	recent := block <= finalized+peerFetchWindowBlocks && block+peerFetchWindowBlocks >= finalized
	if !recent || !verifyProvider(key, peerRecordFetchMessage(genesis, recipient, block), signature) {
		writeError(w, http.StatusForbidden, "mailbox: not a recent fetch by the lease's provider")
		return
	}
	records, err := s.current(r.Context(), recipient, finalized)
	if err != nil {
		s.peerChainError(w, recipient, err)
		return
	}
	body, err := proto.Marshal(&meshv1.PeerRecordList{Records: records})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "mailbox: cannot encode the records")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// sweepPeerRecords drops what is held for leases that ended, and records past
// their deadline. Confirmation ends neither.
func (s *Server) sweepPeerRecords(ctx context.Context) int {
	if s.peers == nil {
		return 0
	}
	deleted := 0
	finalized, finalizedErr := s.validator.FinalizedBlock(ctx)
	for _, leaseID := range s.peers.recipients() {
		facts, exists, err := s.validator.Lease(ctx, leaseID)
		if err != nil {
			s.log.Warn("sweep: deletion check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		if !exists || facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired {
			s.peers.forget(leaseID)
			deleted++
			continue
		}
		for _, record := range s.peers.list(leaseID) {
			if finalizedErr == nil && record.deadline <= finalized {
				s.peers.drop(leaseID, record)
				deleted++
			}
		}
	}
	return deleted
}
