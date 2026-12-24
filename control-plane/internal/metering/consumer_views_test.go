package metering

import (
	"context"

	"crypto/ed25519"
	"errors"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// consumerFixtureWithLines accepts n statements for the fixture's workload
// (each a new charge, under an epoch that started before them) and returns
// their invoice line ids in acceptance order.
func consumerFixtureWithLines(t *testing.T, n int) (*postgresFixture, []string) {
	t.Helper()
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
	var lines []string
	for i := 0; i < n; i++ {
		// A changed counter makes each statement a new charge; an identical one
		// would be stored as unchanged (see TestPostgresUnchangedStatementsAreNotStored).
		// Periods end in the past and move forward, so none is ahead of the clock.
		response := f.signedResponse(uint64(i+1), uint64(f.now.Unix())-uint64(10*(n-i)))
		response.Summary.CpuCoreSeconds += uint64(i) * 100
		response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
		accepted, err := f.service.RecordUsage(ctx, f.providerID, response)
		if err != nil || accepted.Outcome != OutcomeAccepted {
			t.Fatalf("statement %d: outcome=%s err=%v", i+1, accepted.Outcome, err)
		}
		lines = append(lines, accepted.InvoiceLineID)
	}
	return f, lines
}

func consumerFixtureWithTwoLines(t *testing.T) (*postgresFixture, []string) {
	t.Helper()
	return consumerFixtureWithLines(t, 2)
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
	if want := f.now.Add(-2 * 10 * time.Second); !line.PeriodEnd.Equal(want) {
		t.Fatalf("period_end = %s, want %s", line.PeriodEnd, want)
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

func TestAPayerRepeatReturnsTheOpenDispute(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	first, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "first reason")
	if err != nil || first.Reused {
		t.Fatalf("first: %+v, err=%v", first, err)
	}
	again, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "a repeat with another reason")
	if err != nil {
		t.Fatalf("repeat: %v", err)
	}
	if !again.Reused || again.DisputeID != first.DisputeID {
		t.Fatalf("repeat = %+v, want the open dispute %s back", again, first.DisputeID)
	}
	disputes, err := f.service.ListDisputes(ctx, lines[0])
	if err != nil || len(disputes) != 1 {
		t.Fatalf("disputes on the line = %d, err=%v, want 1", len(disputes), err)
	}
}

func TestParallelPayerDisputesOnOneLineOpenExactlyOne(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	const parallel = 8
	ids := make(chan string, parallel)
	errs := make(chan error, parallel)
	for i := 0; i < parallel; i++ {
		go func() {
			dispute, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "parallel")
			if err != nil {
				errs <- err
				return
			}
			ids <- dispute.DisputeID
		}()
	}
	seen := map[string]bool{}
	for i := 0; i < parallel; i++ {
		select {
		case id := <-ids:
			seen[id] = true
		case err := <-errs:
			t.Fatalf("parallel raise failed: %v", err)
		}
	}
	if len(seen) != 1 {
		t.Fatalf("parallel raises returned %d distinct disputes, want 1", len(seen))
	}
	var rows int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM metering_disputes WHERE invoice_line_id=$1 AND status='open' AND raised_by='payer'`, lines[0]).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("open payer disputes in the database = %d, want 1", rows)
	}
}

func TestATenantCannotHoldMoreThanFiveOpenDisputes(t *testing.T) {
	f, lines := consumerFixtureWithLines(t, 6)
	ctx := t.Context()

	for i := 0; i < 5; i++ {
		if _, err := f.service.RaiseDispute(ctx, lines[i], DisputePartyPayer, "open"); err != nil {
			t.Fatalf("dispute %d: %v", i+1, err)
		}
	}
	if _, err := f.service.RaiseDispute(ctx, lines[5], DisputePartyPayer, "sixth"); !errors.Is(err, ErrDisputeLimitReached) {
		t.Fatalf("sixth open dispute: err = %v, want ErrDisputeLimitReached", err)
	}
	// Each party has its own slots: the payer's five do not block the provider.
	if _, err := f.service.RaiseDispute(ctx, lines[5], DisputePartyProvider, "provider's first"); err != nil {
		t.Fatalf("provider's first dispute on a tenant line: %v", err)
	}
}

func TestEachPartysOpenDisputesAreCountedSeparately(t *testing.T) {
	f, lines := consumerFixtureWithLines(t, 6)
	ctx := t.Context()

	for i := 0; i < 5; i++ {
		if _, err := f.service.RaiseDispute(ctx, lines[i], DisputePartyPayer, "payer"); err != nil {
			t.Fatalf("payer dispute %d: %v", i+1, err)
		}
		if _, err := f.service.RaiseDispute(ctx, lines[i], DisputePartyProvider, "provider"); err != nil {
			t.Fatalf("provider dispute %d on the same line as the payer's: %v", i+1, err)
		}
	}
	if _, err := f.service.RaiseDispute(ctx, lines[5], DisputePartyPayer, "payer's sixth"); !errors.Is(err, ErrDisputeLimitReached) {
		t.Fatalf("payer's sixth: err = %v, want ErrDisputeLimitReached", err)
	}
	if _, err := f.service.RaiseDispute(ctx, lines[5], DisputePartyProvider, "provider's sixth"); !errors.Is(err, ErrDisputeLimitReached) {
		t.Fatalf("provider's sixth: err = %v, want ErrDisputeLimitReached", err)
	}
	if _, err := f.service.RaiseDispute(ctx, lines[5], DisputePartyOperator, "operator's first"); err != nil {
		t.Fatalf("operator's first dispute: %v", err)
	}
}

func TestAProviderRepeatReturnsItsOpenDispute(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	first, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyProvider, "first")
	if err != nil || first.Reused {
		t.Fatalf("first: %+v, err=%v", first, err)
	}
	again, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyProvider, "again")
	if err != nil || !again.Reused || again.DisputeID != first.DisputeID {
		t.Fatalf("repeat = %+v, err=%v, want the provider's open dispute %s", again, err, first.DisputeID)
	}
	// The payer's dispute on the same line is a different party's and opens normally.
	if payer, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "payer"); err != nil || payer.Reused {
		t.Fatalf("payer on the same line = %+v, err=%v, want a new dispute", payer, err)
	}
}

func TestAnOperatorResolutionFreesAPayerSlot(t *testing.T) {
	f, lines := consumerFixtureWithLines(t, 6)
	ctx := t.Context()

	var first Dispute
	for i := 0; i < 5; i++ {
		d, err := f.service.RaiseDispute(ctx, lines[i], DisputePartyPayer, "open")
		if err != nil {
			t.Fatalf("dispute %d: %v", i+1, err)
		}
		if i == 0 {
			first = d
		}
	}
	if _, err := f.service.RaiseDispute(ctx, lines[5], DisputePartyPayer, "sixth"); !errors.Is(err, ErrDisputeLimitReached) {
		t.Fatalf("sixth before resolution: err = %v, want ErrDisputeLimitReached", err)
	}
	resolved, err := f.service.ResolveDispute(ctx, first.DisputeID, DisputeStatusResolvedRefundPayer, operatorFor(t, f), nil)
	if err != nil || resolved.Status != DisputeStatusResolvedRefundPayer {
		t.Fatalf("resolve: %+v, err=%v", resolved, err)
	}
	if _, err := f.service.RaiseDispute(ctx, lines[5], DisputePartyPayer, "after resolution"); err != nil {
		t.Fatalf("after resolution: %v", err)
	}
}

func TestResolveRefusesWhatIsNotAnOpenDispute(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	d, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "open")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.ResolveDispute(ctx, d.DisputeID, DisputeStatusOpen, operatorFor(t, f), nil); !errors.Is(err, ErrInvalidDisputeOutcome) {
		t.Fatalf("open as an outcome: err = %v, want ErrInvalidDisputeOutcome", err)
	}
	if _, err := f.service.ResolveDispute(ctx, "00000000-0000-0000-0000-000000000000", DisputeStatusResolvedPayProvider, operatorFor(t, f), nil); !errors.Is(err, ErrDisputeNotFound) {
		t.Fatalf("unknown dispute: err = %v, want ErrDisputeNotFound", err)
	}
	if _, err := f.service.ResolveDispute(ctx, d.DisputeID, DisputeStatusResolvedPayProvider, operatorFor(t, f), nil); err != nil {
		t.Fatalf("first resolution: %v", err)
	}
	if _, err := f.service.ResolveDispute(ctx, d.DisputeID, DisputeStatusResolvedRefundPayer, operatorFor(t, f), nil); !errors.Is(err, ErrDisputeNotOpen) {
		t.Fatalf("second resolution: err = %v, want ErrDisputeNotOpen", err)
	}
}

func TestParallelDisputesCannotPassTheTenantLimit(t *testing.T) {
	f, lines := consumerFixtureWithLines(t, 8)
	ctx := t.Context()

	results := make(chan error, len(lines))
	for _, line := range lines {
		go func(line string) {
			_, err := f.service.RaiseDispute(ctx, line, DisputePartyPayer, "parallel")
			results <- err
		}(line)
	}
	accepted, refused := 0, 0
	for range lines {
		err := <-results
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, ErrDisputeLimitReached):
			refused++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if accepted != 5 || refused != 3 {
		t.Fatalf("accepted %d, refused %d; want exactly 5 and 3", accepted, refused)
	}
	var open int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM metering_disputes d JOIN invoice_lines i ON i.invoice_line_id=d.invoice_line_id WHERE i.consumer_id=$1 AND d.status='open'`, f.ownerID).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 5 {
		t.Fatalf("open disputes in the database = %d, want 5", open)
	}
}

// operatorFor creates an operator's user row, which the resolver column refers to.
func operatorFor(t *testing.T, f *postgresFixture) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := f.pool.Exec(t.Context(), `INSERT INTO users (user_id, display_name, role) VALUES ($1, 'operator', 'operator_admin')`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestTheTenantOfALineCannotDecideItsDispute(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	d, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "open")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.ResolveDispute(ctx, d.DisputeID, DisputeStatusResolvedPayProvider, f.ownerID, nil); !errors.Is(err, ErrDisputeResolverIsConsumer) {
		t.Fatalf("tenant deciding its own dispute: err = %v, want ErrDisputeResolverIsConsumer", err)
	}
	var status string
	if err := f.pool.QueryRow(ctx, `SELECT status FROM metering_disputes WHERE dispute_id=$1`, d.DisputeID).Scan(&status); err != nil || status != "open" {
		t.Fatalf("status after the refused decision = %q, err=%v, want open", status, err)
	}
}

func TestAResolutionRecordsWhoDecidedAndWhen(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	d, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "open")
	if err != nil {
		t.Fatal(err)
	}
	operator := operatorFor(t, f)
	if _, err := f.service.ResolveDispute(ctx, d.DisputeID, DisputeStatusResolvedRefundPayer, operator, nil); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	var by string
	var at *time.Time
	if err := f.pool.QueryRow(ctx, `SELECT resolved_by::text, resolved_at FROM metering_disputes WHERE dispute_id=$1`, d.DisputeID).Scan(&by, &at); err != nil {
		t.Fatal(err)
	}
	if by != operator || at == nil {
		t.Fatalf("resolved_by = %q (want %s), resolved_at = %v; both must be set by the same update", by, operator, at)
	}
}

// A decision is kept only together with its audit row: when the recorder fails,
// the dispute stays open.
func TestAFailedResolutionRecordLeavesTheDisputeOpen(t *testing.T) {
	f, lines := consumerFixtureWithTwoLines(t)
	ctx := t.Context()

	d, err := f.service.RaiseDispute(ctx, lines[0], DisputePartyPayer, "open")
	if err != nil {
		t.Fatal(err)
	}
	failing := func(context.Context, pgx.Tx) error { return errors.New("audit write refused") }
	if _, err := f.service.ResolveDispute(ctx, d.DisputeID, DisputeStatusResolvedRefundPayer, operatorFor(t, f), failing); err == nil {
		t.Fatal("a failed audit write must fail the resolution")
	}
	var status string
	if err := f.pool.QueryRow(ctx, `SELECT status FROM metering_disputes WHERE dispute_id=$1`, d.DisputeID).Scan(&status); err != nil || status != "open" {
		t.Fatalf("status after the failed record = %q, err=%v, want open", status, err)
	}
}
