package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/openinfra/network/internal/callerauth"
	attestationv1 "github.com/openinfra/network/protocol/generated/go/attestation/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// chainMethod is the full gRPC path the caller signs (PLUG_IN.md: the signature
// covers the target).
const chainMethod = "/openinfra.attestation.v1.AttestationService/GetAttestationChain"

// pageSize is the entries asked for per call; the Agent caps it at 100.
const pageSize = 50

// Header names the ADR-067 caller gate reads. Values: account, provider, nonce
// and signature are hex; lease id and expiry are decimal.
const (
	headerAccount   = "x-openinfra-caller-account"
	headerProvider  = "x-openinfra-caller-provider"
	headerLeaseID   = "x-openinfra-caller-lease-id"
	headerNonce     = "x-openinfra-caller-nonce"
	headerExpiresAt = "x-openinfra-caller-expires-at"
	headerSignature = "x-openinfra-caller-signature"
)

// agentQuery is one tenant's read of one workload's chain.
type agentQuery struct {
	Key        ed25519.PrivateKey // the tenant's signing key
	Genesis    [32]byte           // the chain's genesis hash
	Provider   [32]byte           // the provider Agent's account (the audience)
	WorkloadID string
	LeaseID    uint64
	TTL        time.Duration
}

// withHeaders attaches caller headers to an outgoing call.
func withHeaders(ctx context.Context, headers map[string]string) context.Context {
	return metadata.NewOutgoingContext(ctx, metadata.New(headers))
}

// grpcFrame is the exact gRPC message frame: compression flag, 4-byte length,
// message. The signature covers these bytes.
func grpcFrame(message []byte) []byte {
	frame := make([]byte, 5+len(message))
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(message)))
	copy(frame[5:], message)
	return frame
}

// signedHeaders signs one request and returns the six caller headers.
func signedHeaders(q agentQuery, now time.Time, frame []byte) (map[string]string, error) {
	var nonce [callerauth.NonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	expires := uint64(now.Add(q.TTL).Unix())
	req, err := callerauth.Sign(q.Key, q.Genesis, q.Provider, chainMethod, q.LeaseID, nonce, expires, frame)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		headerAccount:   hex.EncodeToString(req.Account[:]),
		headerProvider:  hex.EncodeToString(req.Provider[:]),
		headerLeaseID:   strconv.FormatUint(q.LeaseID, 10),
		headerNonce:     hex.EncodeToString(nonce[:]),
		headerExpiresAt: strconv.FormatUint(expires, 10),
		headerSignature: hex.EncodeToString(req.Signature),
	}, nil
}

// fetchChain reads one workload's whole chain from an Agent, page by page. The
// caller verifies what it gets; the Agent is not trusted for that.
func fetchChain(ctx context.Context, conn grpc.ClientConnInterface, q agentQuery, now func() time.Time) ([]*sharedv1.EventEnvelope, error) {
	client := attestationv1.NewAttestationServiceClient(conn)
	var entries []*sharedv1.EventEnvelope
	var after uint64
	for {
		request := &attestationv1.GetAttestationChainRequest{
			WorkloadId:    q.WorkloadID,
			LeaseId:       q.LeaseID,
			AfterSequence: after,
			PageSize:      pageSize,
		}
		message, err := proto.Marshal(request)
		if err != nil {
			return nil, err
		}
		frame := grpcFrame(message)
		headers, err := signedHeaders(q, now(), frame)
		if err != nil {
			return nil, err
		}
		callCtx := withHeaders(ctx, headers)
		response, err := client.GetAttestationChain(callCtx, request)
		if err != nil {
			return nil, fmt.Errorf("agent refused the chain request: %w", err)
		}
		entries = append(entries, response.GetEntries()...)
		if !response.GetHasMore() {
			return entries, nil
		}
		if response.GetNextAfterSequence() <= after {
			return nil, fmt.Errorf("agent did not advance the page cursor")
		}
		after = response.GetNextAfterSequence()
	}
}
