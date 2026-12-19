package pki

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

func TestChannelBindingWithoutTLSPeerFailsClosed(t *testing.T) {
	if _, err := ChannelBinding(context.Background()); !errors.Is(err, ErrNoChannelBinding) {
		t.Fatalf("no peer: %v", err)
	}
	ctx := peer.NewContext(context.Background(), &peer.Peer{})
	if _, err := ChannelBinding(ctx); !errors.Is(err, ErrNoChannelBinding) {
		t.Fatalf("non-TLS peer: %v", err)
	}
}

// bindingServer is a real TLS 1.3 gRPC server whose interceptor records
// ChannelBinding for each call.
func bindingServer(t *testing.T) (addr string, pool *x509.CertPool, seen chan []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cp.local"}, DNSNames: []string{"cp.local"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	seen = make(chan []byte, 8)
	server := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: CurvePreferences(),
			Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		})),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			value, err := ChannelBinding(ctx)
			if err != nil {
				t.Errorf("server ChannelBinding: %v", err)
			}
			seen <- value
			return handler(ctx, req)
		}),
	)
	controlplanev1.RegisterControlPlaneServiceServer(server, controlplanev1.UnimplementedControlPlaneServiceServer{})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String(), pool, seen
}

// Both ends of one TLS session derive the same 32 bytes; another session does not.
func TestChannelBindingMatchesTheClientsExporterOnlyOnTheSameSession(t *testing.T) {
	addr, pool, seen := bindingServer(t)
	dial := func() *grpc.ClientConn {
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs: pool, ServerName: "cp.local", MinVersion: tls.VersionTLS13, CurvePreferences: CurvePreferences(),
		})))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	call := func(conn *grpc.ClientConn) (client, server []byte) {
		var p peer.Peer
		_ = conn.Invoke(context.Background(), "/openinfra.controlplane.v1.ControlPlaneService/BeginJoin",
			&controlplanev1.BeginJoinRequest{}, &controlplanev1.BeginJoinResponse{}, grpc.Peer(&p))
		info, ok := p.AuthInfo.(credentials.TLSInfo)
		if !ok {
			t.Fatal("client has no TLS info")
		}
		value, err := info.State.ExportKeyingMaterial(ChannelBindingLabel, nil, ChannelBindingLength)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case server = <-seen:
		case <-time.After(5 * time.Second):
			t.Fatal("server never saw the call")
		}
		return value, server
	}
	c1, s1 := call(dial())
	c2, s2 := call(dial())
	if len(s1) != ChannelBindingLength || !bytes.Equal(c1, s1) || !bytes.Equal(c2, s2) {
		t.Fatalf("same-session exporters differ: client %x server %x / client %x server %x", c1, s1, c2, s2)
	}
	if bytes.Equal(s1, s2) {
		t.Fatal("two TLS sessions produced the same exporter value")
	}
}
