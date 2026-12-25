package pki

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/keyinforce"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// fakeRecord is one serial as the registry holds it: its provider and the counter it carries.
type fakeRecord struct {
	providerID string
	rotations  uint64
}

// fakeRegistry holds the records, the provider's present counter, and optional failures.
type fakeRegistry struct {
	records  map[string]fakeRecord
	present  map[string]uint64
	failure  error
	stateErr error
}

func (r *fakeRegistry) RecordCertificate(_ context.Context, serial, providerID string, rotations uint64, _ time.Time) error {
	if r.records == nil {
		r.records = map[string]fakeRecord{}
	}
	r.records[serial] = fakeRecord{providerID: providerID, rotations: rotations}
	return nil
}

func (r *fakeRegistry) CertificateRecord(_ context.Context, serial string) (string, uint64, bool, error) {
	if r.failure != nil {
		return "", 0, false, r.failure
	}
	record, found := r.records[serial]
	return record.providerID, record.rotations, found, nil
}

func (r *fakeRegistry) ProviderRotations(_ context.Context, providerID string) (uint64, error) {
	if r.stateErr != nil {
		return 0, r.stateErr
	}
	return r.present[providerID], nil
}

const recordedProviderID = "abababababababababababababababababababababababababababababababab"

// callMethod runs one unary call through the interceptor, as the connection's certificate.
func callMethod(ctx context.Context, interceptor grpc.UnaryServerInterceptor, method string) error {
	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, noopHandler)
	return err
}

const (
	heartbeatMethod = "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat"
	beginJoinMethod = "/openinfra.controlplane.v1.ControlPlaneService/BeginJoin"
	subjectHeadCall = "/openinfra.controlplane.v1.ControlPlaneService/GetProviderSubjectHead"
)

// recordedFor returns a registry that holds cert's serial for providerID with rotations, and the provider's present counter.
func recordedFor(cert string, providerID string, rotations, present uint64) *fakeRegistry {
	return &fakeRegistry{
		records: map[string]fakeRecord{cert: {providerID: providerID, rotations: rotations}},
		present: map[string]uint64{providerID: present},
	}
}

func TestInterceptorAcceptsAProviderCertificateWhenItsCounterIsCurrent(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 2, 2)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	if err := callMethod(peerContext(cert), interceptor, heartbeatMethod); err != nil {
		t.Fatalf("a recorded certificate with the current counter must be accepted: %v", err)
	}
}

func TestInterceptorRefusesAProviderCertificateWithNoRecord(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, &fakeRegistry{})

	err := callMethod(peerContext(cert), interceptor, heartbeatMethod)
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "join again") {
		t.Fatalf("an unrecorded provider certificate must be refused with a join-again message, got %v", err)
	}
}

func TestInterceptorRefusesAProviderCertificateRecordedForAnotherProvider(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	otherProvider := strings.Repeat("cd", 32)
	registry := recordedFor(cert.SerialNumber.String(), otherProvider, 0, 0)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	if status.Code(callMethod(peerContext(cert), interceptor, heartbeatMethod)) != codes.Unauthenticated {
		t.Fatal("a serial recorded for another provider must be refused")
	}
}

func TestInterceptorRefusesAProviderCertificateWhenTheRecordIsUnavailable(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := &fakeRegistry{failure: errors.New("database is down")}
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	if status.Code(callMethod(peerContext(cert), interceptor, heartbeatMethod)) != codes.Unavailable {
		t.Fatal("an unavailable record must fail closed as unavailable")
	}
}

func TestInterceptorAnswersTryLaterWithoutARegistry(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, nil)

	// A missing registry is the Control Plane's own fault, not a refusal of the certificate: no join-again trailer.
	stream := &trailerStream{}
	err := callMethod(grpc.NewContextWithServerTransportStream(peerContext(cert), stream), interceptor, heartbeatMethod)
	if status.Code(err) != codes.Unavailable || stream.trailer.Get(RefusalKey) != nil {
		t.Fatalf("without a registry: code %s, trailer %v; want Unavailable and no refusal trailer", status.Code(err), stream.trailer)
	}
}

// trailerStream records the trailer a handler sets, as the gRPC transport would send it.
type trailerStream struct {
	grpc.ServerTransportStream
	trailer metadata.MD
}

func (s *trailerStream) Method() string               { return heartbeatMethod }
func (s *trailerStream) SetHeader(metadata.MD) error  { return nil }
func (s *trailerStream) SendHeader(metadata.MD) error { return nil }
func (s *trailerStream) SetTrailer(md metadata.MD) error {
	s.trailer = md
	return nil
}

func TestInterceptorRefusesACertificateWhoseCounterIsLowerThanTheProviders(t *testing.T) {
	// The provider rotated after this certificate was issued: its counter is one behind.
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 1, 2)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	err := callMethod(peerContext(cert), interceptor, heartbeatMethod)
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "before a key rotation") {
		t.Fatalf("a lower counter must be refused as issued before a rotation, got %v", err)
	}
}

func TestInterceptorRefusesACertificateWhoseCounterIsHigherThanTheProviders(t *testing.T) {
	// Fail closed: a counter above the stored one cannot be right, so it is refused too.
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 3, 2)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	if status.Code(callMethod(peerContext(cert), interceptor, heartbeatMethod)) != codes.Unauthenticated {
		t.Fatal("a counter above the provider's stored counter must be refused")
	}
}

func TestInterceptorRefusesAProviderWhoseKeyIsNotInForceWithJoinAgain(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 2, 2)
	registry.stateErr = fmt.Errorf("%w: a rotation is waiting", keyinforce.ErrNotInForce)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	stream := &trailerStream{}
	err := callMethod(grpc.NewContextWithServerTransportStream(peerContext(cert), stream), interceptor, heartbeatMethod)
	if status.Code(err) != codes.Unauthenticated || stream.trailer.Get(RefusalKey)[0] != RefusalJoinAgain {
		t.Fatalf("a key not in force: code %s, trailer %v; want Unauthenticated with the join-again trailer", status.Code(err), stream.trailer)
	}
}

func TestInterceptorAnswersTryLaterWhenTheKeyStateCannotBeRead(t *testing.T) {
	// A stale read or a database fault is the Control Plane's own. The certificate is not refused, so the Agent waits.
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	for _, fault := range []error{keyinforce.ErrReadStale, errors.New("database connection lost")} {
		registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 2, 2)
		registry.stateErr = fault
		interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)
		stream := &trailerStream{}
		err := callMethod(grpc.NewContextWithServerTransportStream(peerContext(cert), stream), interceptor, heartbeatMethod)
		if status.Code(err) != codes.Unavailable || stream.trailer.Get(RefusalKey) != nil {
			t.Fatalf("%v: code %s, trailer %v; want Unavailable and no refusal trailer", fault, status.Code(err), stream.trailer)
		}
	}
}

func TestAMismatchedCounterCarriesTheJoinAgainTrailer(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 1, 2)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	stream := &trailerStream{}
	_ = callMethod(grpc.NewContextWithServerTransportStream(peerContext(cert), stream), interceptor, heartbeatMethod)
	if got := stream.trailer.Get(RefusalKey); len(got) != 1 || got[0] != RefusalJoinAgain {
		t.Fatalf("trailer %v, want %s=%s", stream.trailer, RefusalKey, RefusalJoinAgain)
	}
}

func TestJoinIsExemptSoARotatedAgentCanJoinAgain(t *testing.T) {
	// The old certificate's counter is behind after a rotation. BeginJoin still passes, or the Agent could never join again.
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 1, 2)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	if err := callMethod(peerContext(cert), interceptor, beginJoinMethod); err != nil {
		t.Fatalf("BeginJoin must not depend on the certificate's record: %v", err)
	}
}

func TestOldCertificateIsRefusedOnProviderCallsAfterARotation(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, recordedProviderID, time.Now(), DefaultLeafTTL)
	registry := recordedFor(cert.SerialNumber.String(), recordedProviderID, 1, 2)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, registry)

	if status.Code(callMethod(peerContext(cert), interceptor, subjectHeadCall)) != codes.Unauthenticated {
		t.Fatal("after a rotation the old certificate must be refused on provider calls")
	}
}

func TestInterceptorDoesNotCheckAStaticIdentityAgainstTheRecords(t *testing.T) {
	fixture := newTestCA(t)
	// An operator-provisioned static identity names no provider, so it is not a provider certificate and nothing is recorded.
	cert := issueLeaf(t, fixture.ca, "dev-agent-static", time.Now(), DefaultLeafTTL)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, &fakeRegistry{})

	if err := callMethod(peerContext(cert), interceptor, heartbeatMethod); err != nil {
		t.Fatalf("a static identity is not checked against the records here: %v", err)
	}
}
