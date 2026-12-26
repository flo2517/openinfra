package main

import (
	"context"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// A node's error text is another party's: it comes out short, on one line, without control characters, in quotes, and
// with its status code.
func TestANodesErrorTextCannotDriveTheTerminal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(any, grpc.ServerStream) error {
		return status.Error(codes.PermissionDenied, "no\x1b[2J\r\nrun \"this\"\u202e"+strings.Repeat("x", 5000))
	}))
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()
	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()), nodeWords())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	err = conn.Invoke(context.Background(), queueFullMethodPrefix+"Receive", &queuev1.ReceiveRequest{}, &queuev1.ReceiveResponse{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("the status code must be kept: %v", err)
	}
	got := status.Convert(err).Message()
	if !strings.HasPrefix(got, `"no [2J  run 'this' xxx`) || !strings.HasSuffix(got, `x"`) || len(got) > 210 {
		t.Fatalf("the node's text must be one short quoted line of printable characters, got %q", got)
	}
}
