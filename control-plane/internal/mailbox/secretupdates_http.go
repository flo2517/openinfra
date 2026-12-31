package mailbox

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/secretupdate"
)

// ADR-051 §4 HTTP surface for SecretUpdates:
//
//	PUT /secret-updates/{lease_id}/{secret_id_hex}
//	GET /secret-updates/{lease_id}/{secret_id_hex}
//
// Headers: X-OpenInfra-Secret-Version (decimal u64), X-OpenInfra-Secret-Not-After
// (decimal u64 block number), X-OpenInfra-Consumer-Signature (hex, scheme byte
// plus 64 bytes). The body is the sealed envelope.
//
// The PUT is authenticated as the lease's consumer, read from the same
// finalized lease fact the envelope PUT uses (ADR-045 Amendment 1). That stops a
// forged high-version update from displacing the tenant's real one. The mailbox
// does not verify the TSI signature; the Agent does (ADR-051 decision, option A).
//
// Refusals: 400 for a malformed path or header, 404 for an unknown lease, 503
// when the chain cannot be read (fail closed), 409 for a lease that is not
// Active (Created, Completed, Expired or Disputed), 403 for a signature that does
// not verify as the consumer's, 409 for a stale version or a `not_after_block`
// below the finalized head, 413 for an oversize body, 409 when the per-lease
// secret count is reached, 429 when the lease or its consumer holds its share of
// bytes, and 503 when the store or the mailbox is at its bound.
//
// The mailbox refuses and drops updates past `not_after_block` so that it holds
// nothing it cannot deliver. The Agent still checks the deadline itself.
//
// The consumer digest does not name the receiving mailbox. This is deliberate:
// a tenant may post the same signed update to several mailboxes (there can be
// several Portals), and the version rule makes a replay of the same update
// harmless, because a version the Agent has applied or a stale one is refused
// there. Do not add a mailbox identifier to ConsumerDigest without an ADR.

const (
	SecretVersionHeader   = "X-OpenInfra-Secret-Version"
	SecretNotAfterHeader  = "X-OpenInfra-Secret-Not-After"
	ConsumerSignatureHdr  = "X-OpenInfra-Consumer-Signature"
	SecretTSISignatureHdr = "X-OpenInfra-Secret-TSI-Signature"
	secretUpdatesPathBase = "/secret-updates/"
)

// ErrUpdateExpired reports a secret update whose not_after block has passed.
var ErrUpdateExpired = errors.New("mailbox: secret update is past its not_after block")

// ErrLeaseNotActive reports a secret update for a lease that is not Active.
var ErrLeaseNotActive = errors.New("mailbox: lease is not Active; secret updates are refused")

// parseSecretPath splits /secret-updates/{lease_id}/{secret_id_hex}.
func parseSecretPath(path string) (uint64, [32]byte, error) {
	var sid [32]byte
	rest := strings.TrimPrefix(path, secretUpdatesPathBase)
	if rest == path {
		return 0, sid, ErrBadLeaseID
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return 0, sid, ErrBadLeaseID
	}
	leaseID, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return 0, sid, ErrBadLeaseID
	}
	raw, err := hex.DecodeString(parts[1])
	if err != nil || len(raw) != 32 {
		return 0, sid, ErrBadLeaseID
	}
	copy(sid[:], raw)
	return leaseID, sid, nil
}

func (s *Server) putSecretUpdate(w http.ResponseWriter, r *http.Request) {
	leaseID, sid, err := parseSecretPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	version, err := strconv.ParseUint(r.Header.Get(SecretVersionHeader), 10, 64)
	if err != nil || version == 0 {
		writeError(w, http.StatusBadRequest, "mailbox: "+SecretVersionHeader+" must be a positive decimal u64")
		return
	}
	notAfter, err := strconv.ParseUint(r.Header.Get(SecretNotAfterHeader), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "mailbox: "+SecretNotAfterHeader+" must be a decimal u64")
		return
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(r.Header.Get(ConsumerSignatureHdr), "0x"))
	if err != nil || len(raw) != secretupdate.ConsumerSignatureLen {
		writeError(w, http.StatusBadRequest, ErrBadSignature.Error())
		return
	}
	tsiSig, err := hex.DecodeString(strings.TrimPrefix(r.Header.Get(SecretTSISignatureHdr), "0x"))
	if err != nil || !validTSISignatureLen(len(tsiSig)) {
		writeError(w, http.StatusBadRequest, "mailbox: "+SecretTSISignatureHdr+" must be a composite TSI signature (hex)")
		return
	}
	body, err := readBoundedBody(r, MaxSecretUpdateBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	ctx, proven, ok := s.provePut(w, r, leaseID)
	if !ok {
		return
	}
	facts, exists, signer, err := s.validator.LeaseSigner(ctx, leaseID)
	if err != nil {
		s.log.Warn("SecretUpdate PUT validation failed (chain unavailable); refusing", "lease_id", leaseID)
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, "mailbox: no finalized lease with this id")
		return
	}
	if facts.State != LeaseStateActive {
		writeError(w, http.StatusConflict, ErrLeaseNotActive.Error())
		return
	}
	if over, err := leaseOver(r.Context(), s.validator, facts); err != nil {
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	} else if over {
		writeError(w, http.StatusConflict, ErrLeaseNotActive.Error())
		return
	}
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.log.Warn("SecretUpdate PUT validation failed (genesis unavailable); refusing", "lease_id", leaseID)
		writeError(w, http.StatusServiceUnavailable, "mailbox: the chain genesis is unavailable; refusing")
		return
	}
	if !secretupdate.VerifyConsumer(genesis, leaseID, sid, version, notAfter, body, tsiSig, signer, raw) {
		s.log.Warn("SecretUpdate PUT refused: the signature does not verify against the lease's consumer", "lease_id", leaseID)
		writeError(w, http.StatusForbidden, "mailbox: the signature does not verify against the lease's consumer")
		return
	}
	proven()
	head, err := s.validator.FinalizedBlock(r.Context())
	if err != nil {
		s.log.Warn("SecretUpdate PUT validation failed (finalized head unavailable); refusing", "lease_id", leaseID)
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	}
	if notAfter < head {
		writeError(w, http.StatusConflict, ErrUpdateExpired.Error())
		return
	}
	err = s.admit(len(body)+len(tsiSig), func() error {
		return s.secrets.PutFor(leaseID, facts.Consumer, signer, sid, version, notAfter, tsiSig, body)
	})
	if err != nil {
		switch err {
		case ErrSecretShare:
			writeError(w, http.StatusTooManyRequests, err.Error())
		case ErrUpdateStale:
			writeError(w, http.StatusConflict, err.Error())
		case ErrUpdateTooLarge:
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		case ErrTooManySecrets:
			writeError(w, http.StatusConflict, err.Error())
		case ErrSecretStoreFull, ErrByteBudget:
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "mailbox: secret update not stored")
		}
		return
	}
	s.log.Info("SecretUpdate accepted for pending delivery", "lease_id", leaseID, "version", version)
	w.WriteHeader(http.StatusOK)
}

// getSecretUpdate serves the newest pending update for (lease, secret). The
// response carries the version and the not_after deadline in headers, and the
// signed body (the sealed envelope) as the response body. The Agent checks the
// signature, the deadline and the version itself; the mailbox serves bytes only,
// and a GET is not refused by a chain failure, matching the envelope GET.
func (s *Server) getSecretUpdate(w http.ResponseWriter, r *http.Request) {
	leaseID, sid, err := parseSecretPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pending, ok := s.secrets.Get(leaseID, sid)
	if !ok {
		writeError(w, http.StatusNotFound, "mailbox: no pending secret update for this lease and secret")
		return
	}
	w.Header().Set(SecretVersionHeader, strconv.FormatUint(pending.Version, 10))
	w.Header().Set(SecretNotAfterHeader, strconv.FormatUint(pending.NotAfterBlock, 10))
	w.Header().Set(SecretTSISignatureHdr, hex.EncodeToString(pending.TSISignature))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pending.Envelope)
}

// validTSISignatureLen accepts exactly one composite signature size: the
// Ed25519 half plus ML-DSA-65 or ML-DSA-87 (ADR-050 §1).
func validTSISignatureLen(n int) bool {
	return n == compositesig.Composite65.SignatureSize() || n == compositesig.Composite87.SignatureSize()
}

// ConfigureSecretUpdates sets the secret update store's bounds: the leases with
// a pending update, the bytes held for all of them and the share of one consumer
// account. It replaces the store, so it is called before the server serves.
func (s *Server) ConfigureSecretUpdates(maxLeases, maxBytes, maxPerConsumer int) error {
	if maxLeases < 1 || maxBytes < 1 || maxPerConsumer < 1 {
		return errors.New("mailbox: the secret update bounds must be at least 1")
	}
	s.secrets = newSecretUpdateStore(maxLeases, maxBytes, maxPerConsumer)
	return nil
}

// sweepSecretUpdates drops the updates past their not_after block, then those of
// every lease that is over. A failed chain read keeps what is held until the
// next sweep. Returns the number of updates dropped as expired plus the number
// of leases dropped.
func (s *Server) sweepSecretUpdates(ctx context.Context, chain ChainValidator) int {
	if len(s.secrets.LeaseIDs()) == 0 {
		return 0
	}
	deleted := 0
	if head, err := chain.FinalizedBlock(ctx); err != nil {
		s.log.Warn("sweep: secret update expiry check failed; retrying on the next sweep", "err", err)
	} else {
		deleted += s.secrets.DeleteExpired(head)
	}
	for _, leaseID := range s.secrets.LeaseIDs() {
		facts, exists, err := chain.Lease(ctx, leaseID)
		if err != nil {
			s.log.Warn("sweep: secret update check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		if !exists {
			s.secrets.DeleteLease(leaseID)
			deleted++
			continue
		}
		over, err := leaseOver(ctx, chain, facts)
		if err != nil {
			s.log.Warn("sweep: secret update end check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		if over {
			s.secrets.DeleteLease(leaseID)
			deleted++
		}
	}
	return deleted
}
