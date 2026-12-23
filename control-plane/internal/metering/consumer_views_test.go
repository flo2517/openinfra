package metering

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// consumerFixtureWithTwoLines accepts two statements for the fixture's workload
// (both billable, under an epoch that started before them) and returns their
// invoice line ids in acceptance order.
func consumerFixtureWithTwoLines(t *testing.T) (*postgresFixture, []string) {
	t.Helper()
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
	var lines []string
	for sequence, periodEnd := range []uint64{uint64(f.now.Unix()), uint64(f.now.Unix()) + 60} {
		// A changed counter makes the second statement a new charge; an
		// identical one would be stored as unchanged (see
		// TestPostgresUnchangedStatementsAreNotStored).
		response := f.signedResponse(uint64(sequence+1), periodEnd)
		response.Summary.CpuCoreSeconds += uint64(sequence) * 100
		response.Signature = ed25519.Sign(f.privateKey, signedBytes(response.Summary))
		accepted, err := f.service.RecordUsage(ctx, f.providerID, response)
		if err != nil || accepted.Outcome != OutcomeAccepted {
			t.Fatalf("statement %d: outcome=%s err=%v", sequence+1, accepted.Outcome, err)
		}
		lines = append(lines, accepted.InvoiceLineID)
	}
	return f, lines
}

func TestConsumerSeesOnlyItsOwnInvoiceLines(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()
	repository := NewPostgresRepository(f.pool)

	own, err := repository.ListInvoiceLinesForConsumer(ctx, f.ownerID, "", 10)
	if err != nil {
		t.Fatalf("list own: %v", err)
	}
	if len(own) != 2 {
		t.Fatalf("own lines = %d, want 2", len(own))
	}

	stranger := uuid.NewString()
	if _, err := f.pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'stranger')`, stranger); err != nil {
		t.Fatalf("seed stranger: %v", err)
	}
	others, err := repository.ListInvoiceLinesForConsumer(ctx, stranger, "", 10)
	if err != nil {
		t.Fatalf("list stranger: %v", err)
	}
	if len(others) != 0 {
		t.Fatalf("a stranger sees %d lines, want none", len(others))
	}
	if _, err := repository.ConsumerInvoiceLineFor(ctx, stranger, lines[0]); !errors.Is(err, ErrInvoiceLineNotFound) {
		t.Fatalf("a stranger reads a line: err = %v, want ErrInvoiceLineNotFound", err)
	}
}

func TestConsumerInvoiceLineCarriesItsEvidenceFields(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	repository := NewPostgresRepository(f.pool)

	line, err := repository.ConsumerInvoiceLineFor(t.Context(), f.ownerID, lines[0])
	if err != nil {
		t.Fatalf("read own line: %v", err)
	}
	if line.InvoiceLineID != lines[0] || line.WorkloadID != f.workloadID || line.ProviderID != f.providerID {
		t.Fatalf("line identity = %+v", line)
	}
	if line.Sequence != 1 || line.FinalStatement {
		t.Fatalf("evidence fields: sequence=%d final=%v, want 1 and false", line.Sequence, line.FinalStatement)
	}
	if !line.PeriodEnd.Equal(f.now) {
		t.Fatalf("period_end = %s, want %s", line.PeriodEnd, f.now)
	}
	if !strings.HasPrefix(line.EvidenceHash, "0x") || len(line.EvidenceHash) != 2+64 {
		t.Fatalf("evidence_hash = %q, want 0x and 32 bytes of hex", line.EvidenceHash)
	}
	if line.SupersedesInvoiceLineID != nil {
		t.Fatalf("an original line must not name a superseded line")
	}
}

func TestConsumerInvoiceLinesPageByID(t *testing.T) {
	f, _ := consumerFixtureWithTwoLines(t)
	repository := NewPostgresRepository(f.pool)
	ctx := t.Context()

	first, err := repository.ListInvoiceLinesForConsumer(ctx, f.ownerID, "", 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("first page: %d lines, err=%v", len(first), err)
	}
	second, err := repository.ListInvoiceLinesForConsumer(ctx, f.ownerID, first[0].InvoiceLineID, 1)
	if err != nil || len(second) != 1 {
		t.Fatalf("second page: %d lines, err=%v", len(second), err)
	}
	if second[0].InvoiceLineID == first[0].InvoiceLineID {
		t.Fatalf("the second page repeats the first line")
	}
	rest, err := repository.ListInvoiceLinesForConsumer(ctx, f.ownerID, second[0].InvoiceLineID, 1)
	if err != nil || len(rest) != 0 {
		t.Fatalf("after the last line: %d lines, err=%v, want none", len(rest), err)
	}
}

func TestConsumerCanRaiseAndReadDisputesOnItsOwnLine(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	dispute, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "usage looks too high")
	if err != nil {
		t.Fatalf("raise: %v", err)
	}
	if dispute.RaisedBy != DisputePartyPayer || dispute.Status != DisputeStatusOpen {
		t.Fatalf("dispute = %+v, want payer and open", dispute)
	}
	disputes, err := f.service.ListDisputes(ctx, lines[0])
	if err != nil || len(disputes) != 1 {
		t.Fatalf("list: %d disputes, err=%v", len(disputes), err)
	}
}
