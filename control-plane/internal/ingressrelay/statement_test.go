package ingressrelay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
)

// statementAgent returns a statement of the right size and counts the asks.
type statementAgent struct {
	asks  atomic.Int32
	fail  bool
	short bool
}

func (a *statementAgent) Check(context.Context, uint64, string, string) (bool, error) {
	return false, nil
}

func (a *statementAgent) Answer(context.Context, uint64, [32]byte, uint64, []byte, []byte) ([]byte, error) {
	return nil, context.Canceled
}

func (a *statementAgent) Statement(context.Context, uint64, [32]byte, uint64) ([]byte, error) {
	a.asks.Add(1)
	if a.fail {
		return nil, context.Canceled
	}
	if a.short {
		return make([]byte, 10), nil
	}
	return bytes.Repeat([]byte{5}, challengeframe.StatementLen), nil
}

func statementRequest(t *testing.T, h *harness, lease uint64, expires uint64, mutate func([]byte)) []byte {
	t.Helper()
	req := challengeframe.StatementRequest{GatewayAccount: h.gateway, Lease: lease, Expires: expires}
	req.Signature = ed25519.Sign(h.key, challengeframe.StatementAuthMessage(h.gateway, expires, lease))
	b, err := challengeframe.EncodeStatementRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(b)
	}
	return b
}

// askStatement sends a request; ok is false when the relay closed the connection with no reply.
func askStatement(t *testing.T, addr string, b []byte) ([]byte, bool) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(b); err != nil {
		return nil, false
	}
	stmt, err := challengeframe.ReadStatementReply(c)
	if err != nil {
		return nil, false
	}
	return stmt, true
}

func TestAVerifiedGatewayGetsTheStatement(t *testing.T) {
	agent := &statementAgent{}
	lim := DefaultLimits()
	h := newHarnessWith(t, agent, lim)
	exp := uint64(time.Now().Add(20 * time.Second).Unix())
	stmt, ok := askStatement(t, h.addr, statementRequest(t, h, 1, exp, nil))
	if !ok || len(stmt) != challengeframe.StatementLen {
		t.Fatalf("want the statement, got ok=%v len=%d", ok, len(stmt))
	}
	if agent.asks.Load() != 1 {
		t.Fatalf("the Agent is asked once, got %d", agent.asks.Load())
	}
}

func TestAStatementWithoutAVerifiedSignatureIsRefusedWithoutAsking(t *testing.T) {
	agent := &statementAgent{}
	h := newHarnessWith(t, agent, DefaultLimits())
	exp := uint64(time.Now().Add(20 * time.Second).Unix())
	bad := statementRequest(t, h, 1, exp, func(b []byte) { b[len(b)-1] ^= 1 })
	if _, ok := askStatement(t, h.addr, bad); ok {
		t.Fatal("a bad signature must get no reply")
	}
	unknown := statementRequest(t, h, 9, exp, nil)
	if _, ok := askStatement(t, h.addr, unknown); ok {
		t.Fatal("an unknown lease must get no reply")
	}
	past := statementRequest(t, h, 1, uint64(time.Now().Add(-time.Minute).Unix()), nil)
	if _, ok := askStatement(t, h.addr, past); ok {
		t.Fatal("an expired request must get no reply")
	}
	far := statementRequest(t, h, 1, uint64(time.Now().Add(time.Hour).Unix()), nil)
	if _, ok := askStatement(t, h.addr, far); ok {
		t.Fatal("a request too far ahead must get no reply")
	}
	if agent.asks.Load() != 0 {
		t.Fatalf("the Agent must not be asked for an unverified request, got %d", agent.asks.Load())
	}
}

func TestAnAgentRefusalOrShortStatementIsAZeroReply(t *testing.T) {
	exp := uint64(time.Now().Add(20 * time.Second).Unix())
	for _, agent := range []*statementAgent{{fail: true}, {short: true}} {
		h := newHarnessWith(t, agent, DefaultLimits())
		stmt, ok := askStatement(t, h.addr, statementRequest(t, h, 1, exp, nil))
		if !ok || stmt != nil {
			t.Fatalf("a refusal is an empty reply, got ok=%v len=%d", ok, len(stmt))
		}
	}
}

func TestStatementBudgetPerSourceIsStricterThanAnswers(t *testing.T) {
	agent := &statementAgent{}
	lim := DefaultLimits()
	lim.StatementPerSource = 2
	lim.StatementPerGateway = 2
	h := newHarnessWith(t, agent, lim)
	exp := uint64(time.Now().Add(20 * time.Second).Unix())
	// Each request has its own expiry, so none is a replay of an earlier signature.
	for i := 0; i < 2; i++ {
		if _, ok := askStatement(t, h.addr, statementRequest(t, h, 1, exp+uint64(i), nil)); !ok {
			t.Fatalf("request %d within the budget must be answered", i+1)
		}
	}
	if _, ok := askStatement(t, h.addr, statementRequest(t, h, 1, exp+2, nil)); ok {
		t.Fatal("a third request over the budget must be refused")
	}
	if agent.asks.Load() != 2 {
		t.Fatalf("a refused request must not reach the Agent, asks=%d", agent.asks.Load())
	}
}
