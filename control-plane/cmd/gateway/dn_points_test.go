package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

// DN50: the three resolvers need three operators; two addresses of one operator are refused.
func TestDN50ResolversNeedThreeOperators(t *testing.T) {
	if _, err := ownResolvers([]string{
		"1.1.1.1:853@cloudflare-dns.com", "1.0.0.1:853@cloudflare-dns.com", "9.9.9.9:853@dns.quad9.net",
	}, nil, nil); err == nil {
		t.Fatal("two cloudflare addresses must not count as two operators")
	}
	if _, err := ownResolvers([]string{
		"10.0.0.1:853@ns.example", "1.1.1.1:853@cloudflare-dns.com", "9.9.9.9:853@dns.quad9.net",
	}, nil, nil); err == nil {
		t.Fatal("a resolver without a known operator must name one")
	}
	qs, err := ownResolvers([]string{
		"10.0.0.1:853@ns.example", "1.1.1.1:853@cloudflare-dns.com", "9.9.9.9:853@dns.quad9.net",
	}, nil, []string{"10.0.0.1=example-operator"})
	if err != nil || len(qs) != 3 {
		t.Fatalf("three operators pass: %v", err)
	}
}

// DN51: a failing start check does not stop the gateway: the own-domain intake waits and tries again.
func TestDN51AFailingStartCheckWaitsAndTriesAgain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	started := make(chan struct{})
	start := func(context.Context) error {
		if calls.Add(1) < 3 {
			return errors.New("resolver down")
		}
		return nil
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	begun := time.Now()
	ownGate(ctx, logger, start, time.Millisecond, func() { close(started) })
	if time.Since(begun) > time.Second {
		t.Fatal("the gate must not block the rest of the gateway")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the own-domain intake never started after the check passed")
	}
	if calls.Load() != 3 {
		t.Fatalf("the check ran %d times, want 3", calls.Load())
	}
}
