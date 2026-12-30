package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// bootstrapAllowedMethods are the only two RPCs ADR-027 §2 permits over a
// connection authenticated with a bootstrap (non-CA-chained, self-signed)
// certificate. Matched against the trailing path segment of
// grpc.UnaryServerInfo.FullMethod (e.g.
// "/openinfra.controlplane.v1.ControlPlaneService/CompleteJoin") so this
// doesn't need to import the generated service constants and stays correct
// even if the service is renamed.
var bootstrapAllowedMethods = map[string]bool{
	"/BeginJoin":    true,
	"/CompleteJoin": true,
}

// PeerCertificate extracts the leaf certificate the caller presented on
// this RPC's underlying mTLS connection. ok is false for any non-mTLS
// connection (plaintext dev mode, or a connection with no peer
// certificate) -- callers in that case must fail closed, not assume a
// permissive default.
func PeerCertificate(ctx context.Context) (cert *x509.Certificate, ok bool) {
	p, present := peer.FromContext(ctx)
	if !present {
		return nil, false
	}
	tlsInfo, isTLS := p.AuthInfo.(credentials.TLSInfo)
	if !isTLS || len(tlsInfo.State.PeerCertificates) == 0 {
		return nil, false
	}
	return tlsInfo.State.PeerCertificates[0], true
}

// ChannelBindingLabel and ChannelBindingLength are RFC 9266's tls-exporter
// channel binding: the TLS 1.3 exporter value with this label, an empty
// context, and 32 bytes of output.
const (
	ChannelBindingLabel  = "EXPORTER-Channel-Binding"
	ChannelBindingLength = 32
)

// ErrNoChannelBinding means this RPC did not arrive on a TLS 1.3 connection the
// Control Plane terminates itself (plaintext dev mode, a non-TLS transport, or
// an older protocol version), so there is no exporter value to bind to.
var ErrNoChannelBinding = errors.New("pki: no TLS 1.3 channel binding is available on this connection")

// ChannelBinding returns the RFC 9266 tls-exporter value of the TLS connection
// this RPC arrived on, computed from the Control Plane's own side of the
// connection. It matches the client's value only on the same TLS session, which
// is the whole point (ADR-050 stage 1). It fails closed with ErrNoChannelBinding
// rather than returning an empty or default value.
func ChannelBinding(ctx context.Context) ([]byte, error) {
	p, present := peer.FromContext(ctx)
	if !present {
		return nil, ErrNoChannelBinding
	}
	tlsInfo, isTLS := p.AuthInfo.(credentials.TLSInfo)
	if !isTLS || tlsInfo.State.Version != tls.VersionTLS13 {
		return nil, ErrNoChannelBinding
	}
	value, err := tlsInfo.State.ExportKeyingMaterial(ChannelBindingLabel, nil, ChannelBindingLength)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoChannelBinding, err)
	}
	return value, nil
}

// PeerIdentity resolves the calling provider's identity and whether its
// certificate chains to ca (a previously enrolled/renewed leaf) or is only
// a bootstrap self-signed certificate. providerID/serial are read directly
// off the presented certificate -- providerjoin's RenewCertificate handler
// uses this to enforce "must match the connection this request arrives
// on," per ADR-027 §3, without a separate server-side certificate store.
func PeerIdentity(ctx context.Context, ca *CA) (providerID, serial string, chainVerified bool, ok bool) {
	cert, present := PeerCertificate(ctx)
	if !present {
		return "", "", false, false
	}
	id, idOK := IdentityFromCertificate(cert)
	if !idOK {
		return "", "", false, false
	}
	return id, cert.SerialNumber.String(), ca.ChainVerified(cert, time.Now()), true
}

// UnaryServerInterceptor enforces ADR-027 §4's connectivity-revocation
// requirement and §2's bootstrap-scope restriction on every RPC, not only
// at the TLS handshake: a certificate accepted at handshake time (which
// only checked revocation once, at connect time) does not stay trusted
// forever on an already-open connection -- this runs the same revocation
// check on every single call, bounding a revoked provider's remaining
// connectivity to "at most one more RPC after the operator's
// revoke-provider command lands," not "until this connection happens to
// close." Fails closed: any ambiguity (no peer certificate, unresolvable
// identity, revocation-store error) rejects the call.
func UnaryServerInterceptor(ca *CA, revocation RevocationChecker, certs CertificateRegistry) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		providerID, serial, chainVerified, ok := PeerIdentity(ctx, ca)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "no client certificate identity on this connection")
		}
		if !chainVerified {
			if bootstrapAllowedMethods[methodSuffix(info.FullMethod)] {
				return handler(ctx, req)
			}
			return nil, status.Error(codes.Unauthenticated, "a bootstrap (self-signed) certificate may only call BeginJoin/CompleteJoin")
		}
		if !bootstrapAllowedMethods[methodSuffix(info.FullMethod)] {
			if err := checkRecordedCertificate(ctx, certs, providerID, serial); err != nil {
				return nil, err
			}
		}
		if revocation != nil {
			revoked, err := revocation.IsRevoked(ctx, providerID)
			if err != nil {
				return nil, status.Error(codes.Unavailable, "revocation status is unavailable")
			}
			if revoked {
				return nil, status.Error(codes.PermissionDenied, "provider is revoked")
			}
		}
		return handler(ctx, req)
	}
}

// StreamServerInterceptor is StreamServerInterceptor's unary twin for
// streaming RPCs, added with the first streaming RPC (SubscribeEvents,
// ADR-039 §10): ADR-027 §4's "an already-open connection's very next call
// after revocation must be rejected too" guarantee must not depend on
// whether the RPC happens to be unary or streaming. The check runs once at
// stream establishment -- a stream's authorization is fixed for its
// lifetime by the gRPC contract (mid-stream revocation is a transport-level
// concern, and re-checking per message would put a store read on the
// hot path of every event). Fails closed exactly like the unary
// interceptor: any ambiguity (no peer certificate, unresolvable identity,
// revocation-store error) rejects the stream.
func StreamServerInterceptor(ca *CA, revocation RevocationChecker, certs CertificateRegistry) grpc.StreamServerInterceptor {
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		providerID, serial, chainVerified, ok := PeerIdentity(ss.Context(), ca)
		if !ok {
			return status.Error(codes.Unauthenticated, "no client certificate identity on this connection")
		}
		if !chainVerified {
			if bootstrapAllowedMethods[methodSuffix(info.FullMethod)] {
				return handler(srv, ss)
			}
			return status.Error(codes.Unauthenticated, "a bootstrap (self-signed) certificate may only call BeginJoin/CompleteJoin")
		}
		if !bootstrapAllowedMethods[methodSuffix(info.FullMethod)] {
			if err := checkRecordedCertificate(ss.Context(), certs, providerID, serial); err != nil {
				return err
			}
		}
		if revocation != nil {
			revoked, err := revocation.IsRevoked(ss.Context(), providerID)
			if err != nil {
				return status.Error(codes.Unavailable, "revocation status is unavailable")
			}
			if revoked {
				return status.Error(codes.PermissionDenied, "provider is revoked")
			}
		}
		return handler(srv, ss)
	}
}

// methodSuffix returns the trailing "/Method" segment of a gRPC
// FullMethod ("/pkg.Service/Method" -> "/Method").
func methodSuffix(fullMethod string) string {
	idx := strings.LastIndex(fullMethod, "/")
	if idx < 0 {
		return fullMethod
	}
	return fullMethod[idx:]
}
