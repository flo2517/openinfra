package mailbox

import (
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
// not verify as the consumer's, 409 for a stale version, 413 for an oversize body,
// and 409 when the per-lease secret count is reached.
//
// `not_after_block` is checked by the Agent, not the mailbox. The mailbox has no
// finalized-head fact, and a deadline it cannot judge is not a refusal it makes.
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
	facts, exists, err := s.validator.Lease(r.Context(), leaseID)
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
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.log.Warn("SecretUpdate PUT validation failed (genesis unavailable); refusing", "lease_id", leaseID)
		writeError(w, http.StatusServiceUnavailable, "mailbox: the chain genesis is unavailable; refusing")
		return
	}
	if !secretupdate.VerifyConsumer(genesis, leaseID, sid, version, notAfter, body, tsiSig, facts.Consumer, raw) {
		s.log.Warn("SecretUpdate PUT refused: the signature does not verify against the lease's consumer", "lease_id", leaseID)
		writeError(w, http.StatusForbidden, "mailbox: the signature does not verify against the lease's consumer")
		return
	}
	if err := s.secrets.Put(leaseID, sid, version, notAfter, tsiSig, body); err != nil {
		switch err {
		case ErrUpdateStale:
			writeError(w, http.StatusConflict, err.Error())
		case ErrUpdateTooLarge:
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		case ErrTooManySecrets:
			writeError(w, http.StatusConflict, err.Error())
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
