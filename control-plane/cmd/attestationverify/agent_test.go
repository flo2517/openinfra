package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/openinfra/network/internal/callerauth"
	attestationv1 "github.com/openinfra/network/protocol/generated/go/attestation/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// fakeAgent answers GetAttestationChain from a fixed chain. It checks each
// request with the same callerauth.Verify the Agent's gate runs.
type fakeAgent struct {
	attestationv1.UnimplementedAttestationServiceServer
	t        *testing.T
	genesis  [32]byte
	entries  []*sharedv1.EventEnvelope
	verified int
}

func (f *fakeAgent) GetAttestationChain(ctx context.Context, request *attestationv1.GetAttestationChainRequest) (*attestationv1.GetAttestationChainResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	message, err := proto.Marshal(request)
	if err != nil {
		return nil, err
	}
	req, err := requestFromHeaders(md)
	if err != nil {
		return nil, err
	}
	// The gate computes the body hash from the body it received; the headers
	// do not carry it.
	frame := grpcFrame(message)
	req.BodyHash = sha256.Sum256(frame)
	if err := callerauth.Verify(req, f.genesis, frame); err != nil {
		return nil, err
	}
	f.verified++
	const page = 2
	var out []*sharedv1.EventEnvelope
	for _, e := range f.entries {
		if e.GetSequence() > request.GetAfterSequence() && len(out) < page {
			out = append(out, e)
		}
	}
	last := request.GetAfterSequence()
	if len(out) > 0 {
		last = out[len(out)-1].GetSequence()
	}
	hasMore := false
	for _, e := range f.entries {
		if e.GetSequence() > last {
			hasMore = true
		}
	}
	return &attestationv1.GetAttestationChainResponse{Entries: out, NextAfterSequence: last, HasMore: hasMore}, nil
}

func requestFromHeaders(md metadata.MD) (callerauth.Request, error) {
	var req callerauth.Request
	get := func(name string) (string, error) {
		values := md.Get(name)
		if len(values) != 1 {
			return "", errMissing(name)
		}
		return values[0], nil
	}
	fixed := func(name string, dst []byte) error {
		v, err := get(name)
		if err != nil {
			return err
		}
		b, err := hex.DecodeString(v)
		if err != nil || len(b) != len(dst) {
			return errMissing(name)
		}
		copy(dst, b)
		return nil
	}
	if err := fixed(headerAccount, req.Account[:]); err != nil {
		return req, err
	}
	if err := fixed(headerProvider, req.Provider[:]); err != nil {
		return req, err
	}
	if err := fixed(headerNonce, req.Nonce[:]); err != nil {
		return req, err
	}
	v, err := get(headerLeaseID)
	if err != nil {
		return req, err
	}
	if req.LeaseID, err = strconv.ParseUint(v, 10, 64); err != nil {
		return req, err
	}
	v, err = get(headerExpiresAt)
	if err != nil {
		return req, err
	}
	if req.ExpiresAt, err = strconv.ParseUint(v, 10, 64); err != nil {
		return req, err
	}
	v, err = get(headerSignature)
	if err != nil {
		return req, err
	}
	if req.Signature, err = hex.DecodeString(v); err != nil {
		return req, err
	}
	req.Method = chainMethod
	return req, nil
}

type missingHeader string

func (m missingHeader) Error() string { return "missing or malformed header " + string(m) }

func errMissing(name string) error { return missingHeader(name) }

func startFakeAgent(t *testing.T, f *fakeAgent) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	attestationv1.RegisterAttestationServiceServer(server, f)
	go func() { _ = server.Serve(listener) }()
	return listener.Addr().String(), server.Stop
}

func testQuery(t *testing.T) (agentQuery, [32]byte) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	var genesis, provider [32]byte
	copy(genesis[:], []byte("genesis-for-the-test-chain-000000"))
	copy(provider[:], []byte("provider-account-for-test-000000"))
	return agentQuery{Key: key, Genesis: genesis, Provider: provider, WorkloadID: "w1", LeaseID: 9, TTL: 5 * time.Minute}, genesis
}

func TestFetchReadsAWholeChainInPagesAndTheAgentVerifiesEachCall(t *testing.T) {
	query, genesis := testQuery(t)
	entries := make([]*sharedv1.EventEnvelope, 0, 3)
	for seq := uint64(1); seq <= 3; seq++ {
		entries = append(entries, &sharedv1.EventEnvelope{Sequence: seq, SubjectId: []byte("p:w1"), EventId: hex.EncodeToString([]byte{byte(seq)})})
	}
	agent := &fakeAgent{t: t, genesis: genesis, entries: entries}
	addr, stop := startFakeAgent(t, agent)
	defer stop()

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	got, err := fetchChain(context.Background(), conn, query, time.Now)
	if err != nil {
		t.Fatalf("fetch refused: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 entries across pages, got %d", len(got))
	}
	if agent.verified < 2 {
		t.Fatalf("the Agent should have verified each page, verified %d", agent.verified)
	}
}

func TestAHeaderSignedForAnotherLeaseIsRefused(t *testing.T) {
	query, genesis := testQuery(t)
	agent := &fakeAgent{t: t, genesis: genesis}
	addr, stop := startFakeAgent(t, agent)
	defer stop()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	request := &attestationv1.GetAttestationChainRequest{WorkloadId: "w1", LeaseId: 9}
	message, _ := proto.Marshal(request)
	headers, err := signedHeaders(query, time.Now(), grpcFrame(message))
	if err != nil {
		t.Fatal(err)
	}
	headers[headerLeaseID] = "10" // the signature covers lease 9
	client := attestationv1.NewAttestationServiceClient(conn)
	if _, err := client.GetAttestationChain(withHeaders(context.Background(), headers), request); err == nil {
		t.Fatal("a request whose lease header does not match the signature was accepted")
	}
}
