package eventlog_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/eventlog"
)

// submitProviderChain seeds one provider workload, submits two anchored
// PROVIDER_ATTESTED entries, and returns the chain's subject id and the second
// entry, which a snapshot covers.
func submitProviderChain(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repository *eventlog.PostgresRepository, signer testSigner) (eventlog.Entry, eventlog.Entry, []byte, eventlog.ChainAnchor) {
	t.Helper()
	repository.SetChainAnchorChecker(anchorStub{anchored: true})
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	subjectID := []byte("provider-a:" + workloadID)
	anchor := eventlog.ChainAnchor{LeaseID: 9, BlockHash: [32]byte{7}}

	first := eventlog.Sign(signer, eventlog.SubjectProviderAttested, subjectID, 1, eventlog.ZeroHash, "RUNNING", []byte(`{}`), &anchor)
	if err := repository.SubmitProviderSigned(ctx, "provider-a", first, signer.PublicKey()); err != nil {
		t.Fatalf("submit first entry: %v", err)
	}
	second := eventlog.Sign(signer, eventlog.SubjectProviderAttested, subjectID, 2, first.EventID, "RUNNING", []byte(`{}`), &anchor)
	if err := repository.SubmitProviderSigned(ctx, "provider-a", second, signer.PublicKey()); err != nil {
		t.Fatalf("submit second entry: %v", err)
	}
	return first, second, subjectID, anchor
}

func snapshotPayload(t *testing.T, covered eventlog.Entry, anchorSequence uint64) []byte {
	t.Helper()
	encoded, err := eventlog.EncodeProviderSnapshotPayload(eventlog.ProviderSnapshotPayload{
		CoveredSequence: covered.Sequence,
		CoveredEventID:  hexID(covered.EventID),
		AnchorSequence:  anchorSequence,
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func hexID(id [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range id {
		out[2*i] = digits[b>>4]
		out[2*i+1] = digits[b&0x0f]
	}
	return string(out)
}

func TestSubmitProviderSignedAcceptsAGenuineSnapshot(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	signer := newTestSigner(t)
	first, second, subjectID, anchor := submitProviderChain(t, ctx, pool, repository, signer)

	snapshot := eventlog.Sign(signer, eventlog.SubjectProviderAttested, subjectID, 3, second.EventID, "SNAPSHOT", snapshotPayload(t, second, first.Sequence), &anchor)
	if err := repository.SubmitProviderSigned(ctx, "provider-a", snapshot, signer.PublicKey()); err != nil {
		t.Fatalf("a genuine snapshot must be accepted: %v", err)
	}
}

func TestSubmitProviderSignedRefusesASnapshotWithAWrongCoveredID(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	signer := newTestSigner(t)
	first, second, subjectID, anchor := submitProviderChain(t, ctx, pool, repository, signer)

	wrong := eventlog.ProviderSnapshotPayload{CoveredSequence: second.Sequence, CoveredEventID: hexID([32]byte{0xee}), AnchorSequence: first.Sequence}
	payload, err := eventlog.EncodeProviderSnapshotPayload(wrong)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := eventlog.Sign(signer, eventlog.SubjectProviderAttested, subjectID, 3, second.EventID, "SNAPSHOT", payload, &anchor)
	err = repository.SubmitProviderSigned(ctx, "provider-a", snapshot, signer.PublicKey())
	if !errors.Is(err, eventlog.ErrSnapshotCheck) {
		t.Fatalf("a snapshot naming the wrong covered id: err = %v, want ErrSnapshotCheck", err)
	}
}

func TestPruneRefusesProviderAttestedChainsInCode(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	_, err := repository.Prune(ctx, eventlog.SubjectProviderAttested, []byte("provider-a:x"), time.Duration(0))
	if !errors.Is(err, eventlog.ErrProviderChainPruneBlocked) {
		t.Fatalf("pruning a provider-attested chain: err = %v, want ErrProviderChainPruneBlocked", err)
	}
}
