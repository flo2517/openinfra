package providerjoin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/eventlog"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeEventExporter is an EventExporter stub recording what SubscribeEvents
// asked for and returning canned entries.
type fakeEventExporter struct {
	entries []eventlog.Entry
	err     error

	gotSubjectType   eventlog.SubjectType
	gotSubjectID     []byte
	gotSinceSequence uint64
	gotLimit         int
	calls            int
}

func (f *fakeEventExporter) ExportSubject(_ context.Context, subjectType eventlog.SubjectType, subjectID []byte, sinceSequence uint64, limit int) ([]eventlog.Entry, error) {
	f.calls++
	f.gotSubjectType = subjectType
	f.gotSubjectID = subjectID
	f.gotSinceSequence = sinceSequence
	f.gotLimit = limit
	if f.err != nil {
		return nil, f.err
	}
	return f.entries, nil
}

// fakeSubscribeStream records every response the handler sends. The
// embedded grpc.ServerStream is nil on purpose: the handler under test
// only ever calls Context() and Send(), and any other call panicking is
// the test failing loudly, not silently passing.
type fakeSubscribeStream struct {
	grpc.ServerStream
	ctx      context.Context
	sent     []*controlplanev1.SubscribeEventsResponse
	attempts int
	sendErr  error
}

func (f *fakeSubscribeStream) Context() context.Context { return f.ctx }

func (f *fakeSubscribeStream) Send(resp *controlplanev1.SubscribeEventsResponse) error {
	f.attempts++
	if f.sendErr != nil {
		return f.sendErr
	}
	f.sent = append(f.sent, resp)
	return nil
}

func newSubscribeTestService(t *testing.T, exporter EventExporter) *Service {
	t.Helper()
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.SetEventExporter(exporter)
	return service
}

func TestSubscribeEventsFailsLoudlyWithoutAnExporter(t *testing.T) {
	// SetEventExporter deliberately left unset: a witness must get an
	// explicit "not configured" error, never a stream that looks like a
	// complete (empty) history.
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	stream := &fakeSubscribeStream{ctx: wildcardScopeCtx()}

	err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType: "workload",
		SubjectId:   []byte("w-1"),
	}, stream)
	if code := status.Code(err); code != codes.Unavailable {
		t.Fatalf("unset exporter must fail with Unavailable, got %v (%v)", code, err)
	}
	if len(stream.sent) != 0 {
		t.Fatalf("no response may be sent when the exporter is unset, got %d", len(stream.sent))
	}
}

func TestSubscribeEventsRequiresBothSubjectArguments(t *testing.T) {
	exporter := &fakeEventExporter{}
	service := newSubscribeTestService(t, exporter)

	for _, request := range []*controlplanev1.SubscribeEventsRequest{
		{SubjectId: []byte("w-1")},                     // missing subject_type
		{SubjectType: "workload"},                      // missing subject_id
		{SubjectType: "workload", SubjectId: []byte{}}, // empty subject_id
	} {
		stream := &fakeSubscribeStream{ctx: wildcardScopeCtx()}
		err := service.SubscribeEvents(request, stream)
		if code := status.Code(err); code != codes.InvalidArgument {
			t.Fatalf("request %+v must fail with InvalidArgument, got %v (%v)", request, code, err)
		}
	}
	if exporter.calls != 0 {
		t.Fatalf("the exporter must not be consulted for an invalid request, got %d calls", exporter.calls)
	}
}

func TestSubscribeEventsStreamsTheFullEnvelopeAndForwardsQuery(t *testing.T) {
	recordedAt := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	entry := eventlog.Entry{
		EventID:         [32]byte{1},
		SubjectType:     eventlog.SubjectType("workload"),
		SubjectID:       []byte("w-1"),
		Sequence:        7,
		PrevEventHash:   [32]byte{2},
		EventType:       "LEASED",
		Payload:         []byte(`{"lease_id":42}`),
		PayloadHash:     [32]byte{3},
		ChainAnchor:     &eventlog.ChainAnchor{LeaseID: 42, BlockHash: [32]byte{4}},
		SignerPublicKey: [32]byte{5},
		Signature:       [64]byte{6},
		RecordedAt:      recordedAt,
	}
	exporter := &fakeEventExporter{entries: []eventlog.Entry{entry}}
	service := newSubscribeTestService(t, exporter)
	stream := &fakeSubscribeStream{ctx: wildcardScopeCtx()}

	err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType:   "workload",
		SubjectId:     []byte("w-1"),
		SinceSequence: 6,
	}, stream)
	if err != nil {
		t.Fatalf("SubscribeEvents() unexpected error: %v", err)
	}
	if exporter.gotSubjectType != "workload" || string(exporter.gotSubjectID) != "w-1" || exporter.gotSinceSequence != 6 {
		t.Fatalf("exporter got subject=%q/%q since=%d, want workload/w-1 since=6", exporter.gotSubjectType, exporter.gotSubjectID, exporter.gotSinceSequence)
	}
	if exporter.gotLimit != eventExportLimit {
		t.Fatalf("exporter limit = %d, want the eventExportLimit bound (%d)", exporter.gotLimit, eventExportLimit)
	}
	if len(stream.sent) != 1 {
		t.Fatalf("sent %d responses, want 1", len(stream.sent))
	}
	got := stream.sent[0].GetEvent()
	if got == nil {
		t.Fatal("response carried no event envelope")
	}
	// Every ADR-039 §10 envelope field must survive the conversion --
	// a witness verifying signatures/anchors needs all of them.
	if got.GetSequence() != 7 || got.GetEventType() != "LEASED" || string(got.GetSubjectType()) != "workload" || string(got.GetSubjectId()) != "w-1" {
		t.Fatalf("envelope core fields mismatch: %+v", got)
	}
	if len(got.GetEventId()) != 64 || len(got.GetPrevEventHash()) != 32 || len(got.GetPayloadHash()) != 32 ||
		len(got.GetSignerPublicKey()) != 32 || len(got.GetSignatureBytes()) != 64 {
		t.Fatalf("envelope hash/signature field sizes mismatch: id=%d prev=%d payload=%d signer=%d sig=%d",
			len(got.GetEventId()), len(got.GetPrevEventHash()), len(got.GetPayloadHash()), len(got.GetSignerPublicKey()), len(got.GetSignatureBytes()))
	}
	if got.GetTimestamp().AsTime().UTC() != recordedAt {
		t.Fatalf("envelope timestamp = %v, want %v", got.GetTimestamp().AsTime(), recordedAt)
	}
	anchor := got.GetChainAnchor()
	if anchor == nil || anchor.GetLeaseId() != 42 || len(anchor.GetBlockHash()) != 32 {
		t.Fatalf("chain anchor mismatch: %+v", anchor)
	}
}

func TestSubscribeEventsStreamsWithoutAChainAnchor(t *testing.T) {
	entry := eventlog.Entry{
		EventID:     [32]byte{1},
		SubjectType: eventlog.SubjectType("workload"),
		SubjectID:   []byte("w-1"),
		Sequence:    1,
		EventType:   "SCHEDULING",
		Payload:     []byte("{}"),
	}
	exporter := &fakeEventExporter{entries: []eventlog.Entry{entry}}
	service := newSubscribeTestService(t, exporter)
	stream := &fakeSubscribeStream{ctx: wildcardScopeCtx()}

	if err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType: "workload",
		SubjectId:   []byte("w-1"),
	}, stream); err != nil {
		t.Fatalf("SubscribeEvents() unexpected error: %v", err)
	}
	if len(stream.sent) != 1 || stream.sent[0].GetEvent().GetChainAnchor() != nil {
		t.Fatal("a pre-lease event (ADR-039 §5's named gap) must stream with a nil chain anchor, not an error")
	}
}

func TestSubscribeEventsPropagatesExporterFailure(t *testing.T) {
	exporter := &fakeEventExporter{err: errors.New("database is on fire")}
	service := newSubscribeTestService(t, exporter)
	stream := &fakeSubscribeStream{ctx: wildcardScopeCtx()}

	err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType: "workload",
		SubjectId:   []byte("w-1"),
	}, stream)
	if code := status.Code(err); code != codes.Internal {
		t.Fatalf("an exporter failure must surface as Internal, got %v (%v)", code, err)
	}
}

func TestSubscribeEventsStopsWhenTheClientDisconnects(t *testing.T) {
	entries := make([]eventlog.Entry, 3)
	for i := range entries {
		entries[i] = eventlog.Entry{SubjectType: "workload", SubjectID: []byte("w-1"), Sequence: uint64(i + 1), EventType: "X"}
	}
	exporter := &fakeEventExporter{entries: entries}
	service := newSubscribeTestService(t, exporter)
	stream := &fakeSubscribeStream{ctx: wildcardScopeCtx(), sendErr: errors.New("client went away")}

	err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType: "workload",
		SubjectId:   []byte("w-1"),
	}, stream)
	if err == nil {
		t.Fatal("a failed Send must propagate the stream error, not report success")
	}
	if stream.attempts != 1 {
		t.Fatalf("handler made %d Send attempts after the failure, want it to stop at the first error", stream.attempts)
	}
}
