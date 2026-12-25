package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func peerContext(cert *x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		Addr: &net.IPAddr{},
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}},
		},
	})
}

func noopHandler(_ context.Context, _ interface{}) (interface{}, error) {
	return "ok", nil
}

func TestInterceptorAllowsBootstrapCertificateOnlyForJoinMethods(t *testing.T) {
	fixture := newTestCA(t)
	cert := selfSignedCert(t)
	ctx := peerContext(cert)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, nil)

	for _, method := range []string{
		"/openinfra.controlplane.v1.ControlPlaneService/BeginJoin",
		"/openinfra.controlplane.v1.ControlPlaneService/CompleteJoin",
	} {
		_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, noopHandler)
		if err != nil {
			t.Fatalf("bootstrap certificate must be allowed to call %s: %v", method, err)
		}
	}

	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat"}, noopHandler)
	if code := status.Code(err); code != codes.Unauthenticated {
		t.Fatalf("bootstrap certificate must be rejected for ReportHeartbeat with Unauthenticated, got %v (%v)", code, err)
	}
}

func TestInterceptorAllowsChainVerifiedCertificateForAnyMethod(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, "provider-a", time.Now(), DefaultLeafTTL)
	ctx := peerContext(cert)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, nil)

	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat"}, noopHandler)
	if err != nil {
		t.Fatalf("a CA-chained certificate must be allowed to call any RPC: %v", err)
	}
}

func TestInterceptorRejectsRevokedProviderOnEveryCall(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, "provider-revoked", time.Now(), DefaultLeafTTL)
	ctx := peerContext(cert)
	interceptor := UnaryServerInterceptor(fixture.ca, fixedRevocation{"provider-revoked": true}, nil)

	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat"}, noopHandler)
	if code := status.Code(err); code != codes.PermissionDenied {
		t.Fatalf("a revoked provider's next RPC (not just its next heartbeat) must be rejected with PermissionDenied, got %v (%v)", code, err)
	}
}

func TestInterceptorRevocationErrorFailsClosed(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, "provider-a", time.Now(), DefaultLeafTTL)
	ctx := peerContext(cert)
	interceptor := UnaryServerInterceptor(fixture.ca, erroringRevocation{}, nil)

	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat"}, noopHandler)
	if err == nil {
		t.Fatal("a revocation-store error on the per-RPC interceptor must fail closed, not silently allow the call")
	}
}

func TestInterceptorRejectsMissingPeerCertificate(t *testing.T) {
	fixture := newTestCA(t)
	interceptor := UnaryServerInterceptor(fixture.ca, alwaysNotRevoked{}, nil)
	_, err := interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/CompleteJoin"}, noopHandler)
	if err == nil {
		t.Fatal("a connection with no peer certificate at all must be rejected, even for CompleteJoin")
	}
}

// fakeServerStream is the minimal grpc.ServerStream a stream-interceptor
// test needs: the interceptors under test only ever read Context(), and
// the handler under test is a stub that records it was reached.
type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context { return f.ctx }

func streamHandlerReached(_ interface{}, _ grpc.ServerStream) error { return nil }

func TestStreamInterceptorAllowsChainVerifiedCertificate(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, "provider-a", time.Now(), DefaultLeafTTL)
	ctx := peerContext(cert)
	interceptor := StreamServerInterceptor(fixture.ca, alwaysNotRevoked{}, nil)
	stream := &fakeServerStream{ctx: ctx}

	err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents"}, streamHandlerReached)
	if err != nil {
		t.Fatalf("a CA-chained certificate must be allowed to open a stream: %v", err)
	}
}

func TestStreamInterceptorRejectsRevokedProviderAtStreamEstablishment(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, "provider-revoked", time.Now(), DefaultLeafTTL)
	ctx := peerContext(cert)
	interceptor := StreamServerInterceptor(fixture.ca, fixedRevocation{"provider-revoked": true}, nil)
	stream := &fakeServerStream{ctx: ctx}

	err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents"}, streamHandlerReached)
	if code := status.Code(err); code != codes.PermissionDenied {
		t.Fatalf("a revoked provider's stream must be rejected with PermissionDenied at establishment, got %v (%v)", code, err)
	}
}

func TestStreamInterceptorRejectsBootstrapCertificateForNonJoinMethods(t *testing.T) {
	fixture := newTestCA(t)
	cert := selfSignedCert(t)
	ctx := peerContext(cert)
	interceptor := StreamServerInterceptor(fixture.ca, alwaysNotRevoked{}, nil)
	stream := &fakeServerStream{ctx: ctx}

	err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents"}, streamHandlerReached)
	if code := status.Code(err); code != codes.Unauthenticated {
		t.Fatalf("a bootstrap certificate must not open a non-join stream, got %v (%v)", code, err)
	}
}

func TestStreamInterceptorRevocationErrorFailsClosed(t *testing.T) {
	fixture := newTestCA(t)
	cert := issueLeaf(t, fixture.ca, "provider-a", time.Now(), DefaultLeafTTL)
	ctx := peerContext(cert)
	interceptor := StreamServerInterceptor(fixture.ca, erroringRevocation{}, nil)
	stream := &fakeServerStream{ctx: ctx}

	err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents"}, streamHandlerReached)
	if err == nil {
		t.Fatal("a revocation-store error on the stream interceptor must fail closed, not silently allow the stream")
	}
}

func TestStreamInterceptorRejectsMissingPeerCertificate(t *testing.T) {
	fixture := newTestCA(t)
	interceptor := StreamServerInterceptor(fixture.ca, alwaysNotRevoked{}, nil)
	stream := &fakeServerStream{ctx: context.Background()}

	err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents"}, streamHandlerReached)
	if err == nil {
		t.Fatal("a stream on a connection with no peer certificate must be rejected")
	}
}
