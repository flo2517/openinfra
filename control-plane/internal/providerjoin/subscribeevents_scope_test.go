package providerjoin

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/userauth"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
)

// wildcardScopeCtx is the context an operator key with the wildcard scope
// produces. Existing stream tests use it, so they keep testing what they
// tested before the scope check existed.
func wildcardScopeCtx() context.Context {
	return userauth.WithSubjectScope(context.Background(), []string{userauth.WildcardScope})
}

func TestSubscribeEventsRefusesASubjectOutsideTheKeysScope(t *testing.T) {
	exporter := &fakeEventExporter{}
	service := newSubscribeTestService(t, exporter)
	stream := &fakeSubscribeStream{ctx: userauth.WithSubjectScope(context.Background(), []string{"WORKLOAD_LIFECYCLE:other"})}

	err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType: "WORKLOAD_LIFECYCLE", SubjectId: []byte("w1"),
	}, stream)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("crossed subject: code = %v (err %v), want PermissionDenied", status.Code(err), err)
	}
	if exporter.calls != 0 {
		t.Fatalf("the exporter ran %d time(s) for a refused subject", exporter.calls)
	}
	if len(stream.sent) != 0 {
		t.Fatal("events were sent for a refused subject")
	}
}

func TestSubscribeEventsServesTheScopedSubject(t *testing.T) {
	exporter := &fakeEventExporter{}
	service := newSubscribeTestService(t, exporter)
	stream := &fakeSubscribeStream{ctx: userauth.WithSubjectScope(context.Background(), []string{"WORKLOAD_LIFECYCLE:w1"})}

	if err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType: "WORKLOAD_LIFECYCLE", SubjectId: []byte("w1"),
	}, stream); err != nil {
		t.Fatalf("scoped subject: %v", err)
	}
	if exporter.calls != 1 {
		t.Fatalf("the exporter ran %d time(s), want 1", exporter.calls)
	}
}

func TestSubscribeEventsWithoutAScopeRefusesEverything(t *testing.T) {
	exporter := &fakeEventExporter{}
	service := newSubscribeTestService(t, exporter)
	stream := &fakeSubscribeStream{ctx: context.Background()}

	err := service.SubscribeEvents(&controlplanev1.SubscribeEventsRequest{
		SubjectType: "WORKLOAD_LIFECYCLE", SubjectId: []byte("w1"),
	}, stream)
	if status.Code(err) != codes.PermissionDenied || exporter.calls != 0 {
		t.Fatalf("no scope must refuse: code=%v calls=%d", status.Code(err), exporter.calls)
	}
}
