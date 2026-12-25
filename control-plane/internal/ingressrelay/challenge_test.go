package ingressrelay

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
)

// challengeAgent answers challenges and must never be asked to check a container.
type challengeAgent struct {
	answers atomic.Int32
	checks  atomic.Int32
}

func (a *challengeAgent) Check(context.Context, uint64, string, string) (bool, error) {
	a.checks.Add(1)
	return false, nil
}

func (a *challengeAgent) Answer(_ context.Context, _ uint64, _ [32]byte, _ uint64, msg, sig []byte) ([]byte, error) {
	a.answers.Add(1)
	return append([]byte("answer:"), sig[:4]...), nil
}

func challengeHarness(t *testing.T, agent *challengeAgent, lim Limits) *harness {
	t.Helper()
	h := newHarnessWith(t, agent, lim)
	return h
}

// newHarnessWith is newHarness with the relay's limits set.
func newHarnessWith(t *testing.T, checker Checker, lim Limits) *harness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{key: priv, pub: pub, cont: startEcho(t)}
	h.gateway[0], h.provider[0], h.genesis[0], h.digest[0] = 1, 2, 3, 4
	h.relay = New(lim, checker)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.addr = ln.Addr().String()
	h.port = ln.Addr().(*net.TCPAddr).Port
	go h.relay.Serve(context.Background(), ln)
	t.Cleanup(func() { ln.Close(); h.relay.CloseAll() })
	if err := h.relay.SetLine(h.line(1)); err != nil {
		t.Fatal(err)
	}
	return h
}

// challengeBytes builds a signed challenge frame for the line of lease 1.
func (h *harness) challengeBytes(t *testing.T, address string, expires uint64, mutate func([]byte)) []byte {
	t.Helper()
	msg := make([]byte, 0, challengeframe.FixedLen+len(address))
	nonce := make([]byte, 32)
	nonce[0] = 9
	msg = append(msg, nonce...)
	msg = append(msg, h.genesis[:]...)
	msg = append(msg, h.provider[:]...)
	lease := make([]byte, 8)
	binary.BigEndian.PutUint64(lease, 1)
	msg = append(msg, lease...)
	block := make([]byte, 8)
	binary.BigEndian.PutUint64(block, 100)
	msg = append(msg, block...)
	msg = append(msg, make([]byte, 32)...)
	al := []byte{0, 0}
	binary.BigEndian.PutUint16(al, uint16(len(address)))
	msg = append(msg, al...)
	msg = append(msg, address...)
	if mutate != nil {
		mutate(msg)
	}
	auth := challengeframe.AuthMessage(h.gateway, h.pub, expires, msg)
	sig := ed25519.Sign(h.key, auth)
	out, err := challengeframe.Encode(challengeframe.Frame{GatewayAccount: h.gateway, Expires: expires, Message: msg, Signature: sig})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// askChallenge sends the bytes and reads the answer; ok is false when the relay closed the connection.
func askChallenge(t *testing.T, addr string, b []byte) ([]byte, bool) {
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
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, false
	}
	out := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, out); err != nil {
		return nil, false
	}
	return out, true
}

func future() uint64 { return uint64(time.Now().Add(30 * time.Second).Unix()) }

func TestAValidChallengeGetsTheAgentsAnswerAndNoContainerCheck(t *testing.T) {
	agent := &challengeAgent{}
	h := challengeHarness(t, agent, DefaultLimits())
	ans, ok := askChallenge(t, h.addr, h.challengeBytes(t, h.hostPort(), future(), nil))
	if !ok || len(ans) == 0 {
		t.Fatal("a valid challenge got no answer")
	}
	if agent.answers.Load() != 1 || agent.checks.Load() != 0 {
		t.Fatalf("answers=%d checks=%d", agent.answers.Load(), agent.checks.Load())
	}
}

func TestChallengesThatDoNotMatchTheLineGetNoAnswer(t *testing.T) {
	cases := map[string]func(*harness) []byte{
		"wrong address": func(h *harness) []byte { return h.challengeBytes(t, "192.0.2.99:40001", future(), nil) },
		"expired": func(h *harness) []byte {
			return h.challengeBytes(t, h.hostPort(), uint64(time.Now().Add(-time.Minute).Unix()), nil)
		},
		"bad signature": func(h *harness) []byte {
			b := h.challengeBytes(t, h.hostPort(), future(), nil)
			b[len(b)-1] ^= 1
			return b
		},
		"unknown lease": func(h *harness) []byte {
			return h.challengeBytes(t, h.hostPort(), future(), func(m []byte) { m[103] = 9 })
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			agent := &challengeAgent{}
			h := challengeHarness(t, agent, DefaultLimits())
			if _, ok := askChallenge(t, h.addr, mk(h)); ok {
				t.Fatal("a refused challenge got an answer")
			}
			if agent.answers.Load() != 0 {
				t.Fatal("the Agent was asked for a refused challenge")
			}
		})
	}
}

func TestAnUnknownFirstByteIsClosedWithNoAnswer(t *testing.T) {
	agent := &challengeAgent{}
	h := challengeHarness(t, agent, DefaultLimits())
	if _, ok := askChallenge(t, h.addr, []byte{0x07, 0, 0, 0}); ok {
		t.Fatal("an unknown kind got an answer")
	}
}

func TestChallengesAreRateLimitedPerSource(t *testing.T) {
	agent := &challengeAgent{}
	lim := DefaultLimits()
	lim.ChallengePerSource = 1
	h := challengeHarness(t, agent, lim)
	if _, ok := askChallenge(t, h.addr, h.challengeBytes(t, h.hostPort(), future(), nil)); !ok {
		t.Fatal("the first challenge got no answer")
	}
	if _, ok := askChallenge(t, h.addr, h.challengeBytes(t, h.hostPort(), future(), nil)); ok {
		t.Fatal("the second challenge from the same source was answered")
	}
	if agent.answers.Load() != 1 {
		t.Fatalf("answers=%d", agent.answers.Load())
	}
}
