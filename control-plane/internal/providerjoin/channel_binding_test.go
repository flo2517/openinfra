package providerjoin

// ADR-050 stage 1, RFC 9266: the composite join signature bound to the TLS
// session (test 4 of the ADR).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/pki"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func fixedBinding(value []byte) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) { return value, nil }
}

func boundRequest(t *testing.T, k agentKeys, begin *controlplanev1.BeginJoinResponse, exporter []byte) *controlplanev1.CompleteJoinRequest {
	t.Helper()
	msg := signedBytes(k, begin)
	sig, err := k.composite.Sign(JoinBoundCompositeContext, append(bytes.Clone(msg), exporter...))
	if err != nil {
		t.Fatal(err)
	}
	request := completeRequest(begin, ed25519.Sign(k.ed, msg), sig)
	request.TlsChannelBinding = true
	return request
}

func TestJoinBoundContextIsPinned(t *testing.T) {
	if JoinBoundCompositeContext != "openinfra/join-tls/v2" {
		t.Fatalf("JoinBoundCompositeContext = %q", JoinBoundCompositeContext)
	}
}

func TestChannelBoundJoinCompletesOnTheSameSession(t *testing.T) {
	service, _ := newCompositeService()
	exporter := bytes.Repeat([]byte{7}, 32)
	service.channelBinding = fixedBinding(exporter)
	k := newAgentKeys(t)
	begin, err := compositeBegin(t, service, k, k.composite.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteJoin(context.Background(), boundRequest(t, k, begin, exporter)); err != nil {
		t.Fatalf("bound join on the matching session: %v", err)
	}
}

// The challenge is signed on one TLS session and presented on another.
func TestChannelBoundJoinIsRefusedOnAnotherSession(t *testing.T) {
	service, _ := newCompositeService()
	service.channelBinding = fixedBinding(bytes.Repeat([]byte{9}, 32)) // the session the server sees
	k := newAgentKeys(t)
	begin, err := compositeBegin(t, service, k, k.composite.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CompleteJoin(context.Background(), boundRequest(t, k, begin, bytes.Repeat([]byte{7}, 32))) // signed on another
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code = %s (%v), want Unauthenticated", status.Code(err), err)
	}
}

// Flipping the flag in either direction never turns one form into the other.
func TestChannelBindingFlagCannotBeFlippedToDowngradeOrUpgrade(t *testing.T) {
	exporter := bytes.Repeat([]byte{7}, 32)
	k := newAgentKeys(t)
	for name, flip := range map[string]func(r *controlplanev1.CompleteJoinRequest){
		"bound signature, flag cleared": func(r *controlplanev1.CompleteJoinRequest) { r.TlsChannelBinding = false },
	} {
		t.Run(name, func(t *testing.T) {
			service, _ := newCompositeService()
			service.channelBinding = fixedBinding(exporter)
			begin, _ := compositeBegin(t, service, k, k.composite.PublicKey())
			request := boundRequest(t, k, begin, exporter)
			flip(request)
			if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("code = %s, want Unauthenticated", status.Code(err))
			}
		})
	}
	t.Run("unbound signature, flag set", func(t *testing.T) {
		service, _ := newCompositeService()
		service.channelBinding = fixedBinding(exporter)
		begin, _ := compositeBegin(t, service, k, k.composite.PublicKey())
		msg := signedBytes(k, begin)
		sig, _ := k.composite.Sign(JoinCompositeContext, msg)
		request := completeRequest(begin, ed25519.Sign(k.ed, msg), sig)
		request.TlsChannelBinding = true
		if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("code = %s, want Unauthenticated", status.Code(err))
		}
	})
}

func TestChannelBindingRequestedWithoutAnyTLSBindingFailsClosed(t *testing.T) {
	service, _ := newCompositeService() // default pki.ChannelBinding: this context has no TLS peer
	k := newAgentKeys(t)
	begin, _ := compositeBegin(t, service, k, k.composite.PublicKey())
	_, err := service.CompleteJoin(context.Background(), boundRequest(t, k, begin, bytes.Repeat([]byte{7}, 32)))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}

	service.channelBinding = func(context.Context) ([]byte, error) { return nil, errors.New("boom") }
	begin, _ = compositeBegin(t, service, k, k.composite.PublicKey())
	_, err = service.CompleteJoin(context.Background(), boundRequest(t, k, begin, bytes.Repeat([]byte{7}, 32)))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}

	service.channelBinding = nil
	begin, _ = compositeBegin(t, service, k, k.composite.PublicKey())
	_, err = service.CompleteJoin(context.Background(), boundRequest(t, k, begin, bytes.Repeat([]byte{7}, 32)))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("nil binding func: code = %s, want FailedPrecondition", status.Code(err))
	}
}

func TestChannelBindingWithoutCompositeKeyIsRejected(t *testing.T) {
	service, _ := newCompositeService()
	service.channelBinding = fixedBinding(bytes.Repeat([]byte{7}, 32))
	k := newAgentKeys(t)
	begin, _ := compositeBegin(t, service, k, nil)
	msg := signedBytes(k, begin)
	request := completeRequest(begin, ed25519.Sign(k.ed, msg), nil)
	request.TlsChannelBinding = true
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %s, want InvalidArgument", status.Code(err))
	}
}

func TestDefaultServiceUsesPKIChannelBinding(t *testing.T) {
	service, _ := newCompositeService()
	_, err := service.channelBinding(context.Background())
	if !errors.Is(err, pki.ErrNoChannelBinding) {
		t.Fatalf("default binding without a TLS peer = %v, want pki.ErrNoChannelBinding", err)
	}
}

func TestBeginJoinAdvertisesChannelBindingOnlyWhenAvailable(t *testing.T) {
	service, _ := newCompositeService()
	k := newAgentKeys(t)

	begin, err := compositeBegin(t, service, k, k.composite.PublicKey()) // default: no TLS peer here
	if err != nil {
		t.Fatal(err)
	}
	if begin.TlsChannelBindingSupported {
		t.Fatal("advertised channel binding on a connection that has none")
	}

	service.channelBinding = fixedBinding(bytes.Repeat([]byte{7}, 32))
	begin, err = compositeBegin(t, service, k, k.composite.PublicKey())
	if err != nil || !begin.TlsChannelBindingSupported {
		t.Fatalf("channel binding not advertised on a TLS 1.3 connection: %v", err)
	}
}
