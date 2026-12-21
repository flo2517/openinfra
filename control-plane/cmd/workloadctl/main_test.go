package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func init() { dialTimeout = 500 * time.Millisecond }

func TestSplitAddresses(t *testing.T) {
	got := splitAddresses(" a:1 , b:2,,c:3 ")
	if len(got) != 3 || got[0] != "a:1" || got[1] != "b:2" || got[2] != "c:3" {
		t.Fatalf("got %v", got)
	}
	if len(splitAddresses("")) != 0 {
		t.Fatal("an empty value must give no addresses")
	}
}

func listen(t *testing.T) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	go func() { _ = server.Serve(listener) }()
	return listener.Addr().String(), server.Stop
}

func TestDialAnySkipsADeadAddressAndUsesTheNext(t *testing.T) {
	// A closed listener's port refuses connections.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddress := closed.Addr().String()
	_ = closed.Close()
	liveAddress, stop := listen(t)
	defer stop()

	connection, address, err := dialAny(context.Background(), []string{deadAddress, liveAddress}, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if address != liveAddress {
		t.Fatalf("connected to %s, want %s", address, liveAddress)
	}
}

func TestDialAnyPrefersTheFirstAddressThatAnswers(t *testing.T) {
	first, stopFirst := listen(t)
	defer stopFirst()
	second, stopSecond := listen(t)
	defer stopSecond()
	connection, address, err := dialAny(context.Background(), []string{first, second}, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if address != first {
		t.Fatalf("connected to %s, want the first address %s", address, first)
	}
}

func TestDialAnyNamesEveryFailureAndBoundsTheList(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddress := closed.Addr().String()
	_ = closed.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // every attempt fails at once; the test is about the error shape
	if _, _, err := dialAny(ctx, []string{deadAddress}, grpc.WithTransportCredentials(insecure.NewCredentials())); err == nil || !strings.Contains(err.Error(), deadAddress) {
		t.Fatalf("the error must name the address that failed, got %v", err)
	}
	tooMany := make([]string, maxAddresses+1)
	for i := range tooMany {
		tooMany[i] = "127.0.0.1:1"
	}
	if _, _, err := dialAny(context.Background(), tooMany); err == nil {
		t.Fatal("a list over the bound must be refused")
	}
}
