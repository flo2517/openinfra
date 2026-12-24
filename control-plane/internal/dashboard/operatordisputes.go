package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/openinfra/network/internal/metering"
)

// resolveDispute records the outcome of an open invoice-line dispute. Only an
// operator with the admin role can call it. The body names the outcome:
// "resolved_pay_provider" or "resolved_refund_payer". The outcome is stored
// and audited; no money moves here.
func (s *Server) resolveDispute(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	actor, ok := userFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if s.meteringService == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "disputes unavailable"})
		return
	}
	disputeID := r.PathValue("dispute_id")
	if _, err := uuid.Parse(disputeID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "dispute_id must be a UUID"})
		return
	}
	var body struct {
		Outcome string `json:"outcome"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxDisputeBodyBytes)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be JSON with an outcome"})
		return
	}
	outcome := metering.DisputeStatus(body.Outcome)
	if outcome != metering.DisputeStatusResolvedPayProvider && outcome != metering.DisputeStatusResolvedRefundPayer {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "outcome must be resolved_pay_provider or resolved_refund_payer"})
		return
	}
	// The audit action names the outcome, so the audit row says what was decided.
	action := auditActionDisputeResolvePayProvider
	if outcome == metering.DisputeStatusResolvedRefundPayer {
		action = auditActionDisputeResolveRefundPayer
	}
	// The success row is written in the resolution's own transaction: a decision
	// without its audit row is not kept.
	record := func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_events (event_id, occurred_at, actor_user_id, actor_role, action, target_type, target_id, outcome)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			uuid.NewString(), s.now().UTC(), actor.UserID, actor.Role, action, auditTargetDispute, disputeID, auditOutcomeSuccess)
		return err
	}
	dispute, err := s.meteringService.ResolveDispute(ctx, disputeID, outcome, actor.UserID, record)
	switch {
	case errors.Is(err, metering.ErrDisputeResolverIsConsumer):
		s.recordAudit(ctx, actor, action, auditTargetDispute, disputeID, auditOutcomeDenied)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "the tenant of this invoice line cannot decide its dispute"})
		return
	case errors.Is(err, metering.ErrDisputeNotFound):
		s.recordAudit(ctx, actor, action, auditTargetDispute, disputeID, auditOutcomeError)
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dispute not found"})
		return
	case errors.Is(err, metering.ErrDisputeNotOpen):
		s.recordAudit(ctx, actor, action, auditTargetDispute, disputeID, auditOutcomeError)
		writeJSON(w, http.StatusConflict, map[string]string{"error": "dispute is already resolved"})
		return
	case err != nil:
		s.recordAudit(ctx, actor, action, auditTargetDispute, disputeID, auditOutcomeError)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "dispute could not be resolved"})
		return
	}
	writeJSON(w, http.StatusOK, dispute)
}
