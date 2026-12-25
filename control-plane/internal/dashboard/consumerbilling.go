package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/openinfra/network/internal/metering"
)

// maxDisputeBodyBytes bounds the POST body of a dispute. The reason itself is
// capped at 2000 characters by the metering package and the schema.
const maxDisputeBodyBytes = 8 << 10

// WithMetering wires the metering ledger into an already-constructed Server,
// enabling the tenant's invoice-line and dispute routes. Without it those routes
// answer 503, the same as the other optional features.
func (s *Server) WithMetering(repository *metering.PostgresRepository) *Server {
	s.metering = repository
	s.meteringService = metering.NewService(repository)
	return s
}

// myInvoiceLines lists the caller's invoice lines, one page at a time. The
// cursor is the last invoice_line_id of the previous page.
func (s *Server) myInvoiceLines(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	user, ok := userFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if s.metering == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invoice ledger unavailable"})
		return
	}
	limit := boundedQueryInt(r.URL.Query(), "limit", 50, 1, 100)
	after := r.URL.Query().Get("cursor")
	if after != "" {
		if _, err := uuid.Parse(after); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cursor must be an invoice_line_id"})
			return
		}
	}
	lines, err := s.metering.ListInvoiceLinesForConsumer(ctx, user.UserID, after, limit)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invoice lines unavailable"})
		return
	}
	next := ""
	if len(lines) == limit {
		next = lines[len(lines)-1].InvoiceLineID
	}
	epoch, err := s.acceptedMeteringEpoch(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invoice lines unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invoice_lines": lines, "next_cursor": next, "metering_epoch": epoch})
}

// meteringEpoch says from which date usage is priced (ADR-078 §5). It is public:
// tenants and providers both have to see it.
func (s *Server) meteringEpoch(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if s.metering == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "metering epoch unavailable"})
		return
	}
	epoch, err := s.acceptedMeteringEpoch(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "metering epoch unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metering_epoch": epoch})
}

// acceptedMeteringEpoch is the stored date in RFC 3339, or nil while none is
// accepted: nothing is priced then.
func (s *Server) acceptedMeteringEpoch(ctx context.Context) (*string, error) {
	start, found, err := s.metering.StoredEpoch(ctx)
	if err != nil || !found {
		return nil, err
	}
	date := start.UTC().Format(time.RFC3339)
	return &date, nil
}

// myWorkloadUsage says, span by span, what was read of one of the caller's
// workloads (ADR-078 §5): a measured span with its counters, or
// metering_unavailable with no figure. Another consumer's workload is a 404.
func (s *Server) myWorkloadUsage(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	user, ok := userFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if s.metering == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "usage unavailable"})
		return
	}
	workloadID := r.PathValue("workload_id")
	if _, err := uuid.Parse(workloadID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "workload_id must be a UUID"})
		return
	}
	var after uint64
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		parsed, err := strconv.ParseUint(cursor, 10, 63)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cursor must be a next_cursor"})
			return
		}
		after = parsed
	}
	limit := boundedQueryInt(r.URL.Query(), "limit", 100, 1, 500)
	periods, next, err := s.metering.UsageTimelineFor(ctx, user.UserID, workloadID, after, limit, time.Now())
	if errors.Is(err, metering.ErrWorkloadNotOwned) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "workload not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "usage unavailable"})
		return
	}
	epoch, err := s.acceptedMeteringEpoch(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "usage unavailable"})
		return
	}
	cursor := ""
	if next > 0 {
		cursor = strconv.FormatUint(next, 10)
	}
	writeJSON(w, http.StatusOK, map[string]any{"periods": periods, "next_cursor": cursor, "metering_epoch": epoch})
}

// myInvoiceLine returns one of the caller's invoice lines. Another consumer's
// line is a 404, not a 403, so ids are not confirmed to strangers.
func (s *Server) myInvoiceLine(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	userID, invoiceLineID, ok := s.ownInvoiceLineRequest(ctx, w, r)
	if !ok {
		return
	}
	line, err := s.metering.ConsumerInvoiceLineFor(ctx, userID, invoiceLineID)
	if errors.Is(err, metering.ErrInvoiceLineNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invoice line not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invoice line unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, line)
}

// myInvoiceLineDisputes lists every dispute raised against one of the caller's
// invoice lines, whatever its status.
func (s *Server) myInvoiceLineDisputes(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	userID, invoiceLineID, ok := s.ownInvoiceLineRequest(ctx, w, r)
	if !ok {
		return
	}
	if _, err := s.metering.ConsumerInvoiceLineFor(ctx, userID, invoiceLineID); errors.Is(err, metering.ErrInvoiceLineNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invoice line not found"})
		return
	} else if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invoice line unavailable"})
		return
	}
	disputes, err := s.meteringService.ListDisputes(ctx, invoiceLineID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "disputes unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"disputes": disputes})
}

// raiseMyInvoiceLineDispute opens a dispute on one of the caller's own invoice
// lines. A repeat returns the open one (200); at the limit it is 409. The party is always the payer: the caller cannot raise as the provider
// or the operator through this route.
func (s *Server) raiseMyInvoiceLineDispute(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	userID, invoiceLineID, ok := s.ownInvoiceLineRequest(ctx, w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxDisputeBodyBytes)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be JSON with a reason"})
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" || len([]rune(reason)) > 2000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reason must be 1 to 2000 characters"})
		return
	}
	if _, err := s.metering.ConsumerInvoiceLineFor(ctx, userID, invoiceLineID); errors.Is(err, metering.ErrInvoiceLineNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invoice line not found"})
		return
	} else if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invoice line unavailable"})
		return
	}
	dispute, err := s.meteringService.RaiseDispute(ctx, invoiceLineID, metering.DisputePartyPayer, reason)
	if errors.Is(err, metering.ErrDisputeLimitReached) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "too many open disputes on your invoice lines"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "dispute could not be raised"})
		return
	}
	// A repeat returns the dispute that is already open on the line, not a new one.
	if dispute.Reused {
		writeJSON(w, http.StatusOK, dispute)
		return
	}
	writeJSON(w, http.StatusCreated, dispute)
}

// ownInvoiceLineRequest checks the shared preconditions of the invoice-line
// routes: an authenticated caller, the ledger wired in, and a UUID path id. It
// returns the caller's user id and the path id, and writes the error response
// itself, reporting false when the handler must stop.
func (s *Server) ownInvoiceLineRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) (string, string, bool) {
	user, ok := userFromContext(ctx)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return "", "", false
	}
	if s.metering == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invoice ledger unavailable"})
		return "", "", false
	}
	invoiceLineID := r.PathValue("invoice_line_id")
	if _, err := uuid.Parse(invoiceLineID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invoice_line_id must be a UUID"})
		return "", "", false
	}
	return user.UserID, invoiceLineID, true
}
