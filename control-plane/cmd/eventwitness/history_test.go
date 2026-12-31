package main

import (
	"context"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/openinfra/network/internal/eventlog"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// pagedLog answers at most page events a call, after the asked sequence. With
// repeats, it answers from the start whatever was asked.
type pagedLog struct {
	controlplanev1.ControlPlaneServiceClient
	entries []eventlog.Entry
	page    int
	repeats bool
	calls   int
}

type pagedStream struct {
	grpc.ClientStream
	left []eventlog.Entry
}

func (p *pagedLog) SubscribeEvents(_ context.Context, in *controlplanev1.SubscribeEventsRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[controlplanev1.SubscribeEventsResponse], error) {
	p.calls++
	stream := &pagedStream{}
	for _, entry := range p.entries {
		if (p.repeats || entry.Sequence > in.GetSinceSequence()) && len(stream.left) < p.page {
			stream.left = append(stream.left, entry)
		}
	}
	return stream, nil
}

func (s *pagedStream) Recv() (*controlplanev1.SubscribeEventsResponse, error) {
	if len(s.left) == 0 {
		return nil, io.EOF
	}
	entry := s.left[0]
	s.left = s.left[1:]
	return &controlplanev1.SubscribeEventsResponse{Event: &sharedv1.EventEnvelope{
		EventId: hex.EncodeToString(entry.EventID[:]), EventType: entry.EventType, Payload: entry.Payload,
		SubjectType: string(entry.SubjectType), SubjectId: entry.SubjectID, Sequence: entry.Sequence,
		PrevEventHash: entry.PrevEventHash[:], PayloadHash: entry.PayloadHash[:],
		SignerPublicKey: entry.SignerPublicKey[:], SignatureBytes: entry.Signature[:],
		Timestamp: timestamppb.New(entry.RecordedAt),
	}}, nil
}

func signedLog(t *testing.T, length int) []eventlog.Entry {
	t.Helper()
	signer := newWitnessTestSigner(t)
	var entries []eventlog.Entry
	previous := eventlog.ZeroHash
	for sequence := 1; sequence <= length; sequence++ {
		entry := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte("w"), uint64(sequence), previous, "SCHEDULING", nil, nil)
		entries = append(entries, entry)
		previous = entry.EventID
	}
	return entries
}

func TestAHistoryLongerThanOneAnswerIsReadToItsEnd(t *testing.T) {
	log := &pagedLog{entries: signedLog(t, 7), page: 3}
	entries, err := readHistory(context.Background(), log, string(eventlog.SubjectWorkloadLifecycle), "w")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 7 || log.calls != 4 {
		t.Fatalf("read %d events in %d calls, want 7 in 4", len(entries), log.calls)
	}
	if err := eventlog.VerifyChain(entries); err != nil {
		t.Fatalf("the parts do not join: %v", err)
	}
}

func TestAnAnswerThatStartsAgainIsRejected(t *testing.T) {
	log := &pagedLog{entries: signedLog(t, 7), page: 3, repeats: true}
	_, err := readHistory(context.Background(), log, string(eventlog.SubjectWorkloadLifecycle), "w")
	if err == nil || !strings.Contains(err.Error(), "does not come after") {
		t.Fatalf("a server that repeats the same events must be rejected, got %v", err)
	}
}
