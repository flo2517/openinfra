package ingressrelay

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
)

// Answerer is the Agent's side of an endpoint-ownership challenge. The Agent checks the gateway's
// signature again, signs only for a lease it runs and a host name declared for that lease, and
// returns the answer. The relay never holds the Agent's key.
type Answerer interface {
	Answer(ctx context.Context, lease uint64, gateway [32]byte, expires uint64, msg, sig []byte) ([]byte, error)
}

// answerChallenge runs a connection whose first byte is the challenge kind. The relay checks the
// frame and the gateway's signature itself, before it bothers the Agent: the frame must name a
// lease this relay runs now, with the gateway that owns the line, the line's genesis and provider,
// and the host name the line publishes. Answers are limited per source, per gateway and in total.
// The container never sees any byte of a challenge, and the connection closes after the answer.
func (r *Relay) answerChallenge(c net.Conn, prefix string) {
	_ = c.SetDeadline(time.Now().Add(r.lim.ChallengeTimeout))
	f, err := challengeframe.ReadAfterKind(c)
	if err != nil {
		c.Close()
		return
	}
	now := time.Now()
	if err := challengeframe.Validate(f.Expires, now); err != nil {
		c.Close()
		return
	}
	fields, err := challengeframe.ParseMessage(f.Message)
	if err != nil {
		c.Close()
		return
	}
	r.mu.Lock()
	e, ok := r.entries[fields.Lease]
	var line Line
	if ok {
		line = e.line
	}
	r.mu.Unlock()
	if !ok || line.Gateway != f.GatewayAccount || line.HostPort != fields.Address ||
		line.Genesis != fields.Genesis || line.Provider != fields.Account || line.Lease != fields.Lease {
		c.Close()
		return
	}
	auth := challengeframe.AuthMessage(f.GatewayAccount, line.GatewayKey, f.Expires, f.Message)
	if !VerifyGateway(line.GatewayKey, auth, f.Signature) {
		c.Close()
		return
	}
	answerer, ok := r.checker.(Answerer)
	if !ok || !r.challenges.allow(prefix, f.GatewayAccount, now) {
		c.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.lim.ChallengeAnswerTimeout)
	answer, err := answerer.Answer(ctx, fields.Lease, f.GatewayAccount, f.Expires, f.Message, f.Signature)
	cancel()
	if err != nil || len(answer) == 0 || len(answer) > 0xffff {
		c.Close()
		return
	}
	out := make([]byte, 2, 2+len(answer))
	binary.BigEndian.PutUint16(out, uint16(len(answer)))
	out = append(out, answer...)
	_ = c.SetWriteDeadline(time.Now().Add(r.lim.ChallengeTimeout))
	_, _ = c.Write(out)
	c.Close()
}

// challengeLimiter bounds the answers over a sliding window: per source address prefix, per gateway,
// and in total. A refused challenge spends nothing, and the Agent is not asked.
type challengeLimiter struct {
	mu        sync.Mutex
	perSource int
	perGW     int
	total     int
	window    time.Duration
	all       []time.Time
	bySource  map[string][]time.Time
	byGateway map[[32]byte][]time.Time
}

func newChallengeLimiter(lim Limits) *challengeLimiter {
	return &challengeLimiter{
		perSource: lim.ChallengePerSource, perGW: lim.ChallengePerGateway, total: lim.ChallengeTotal,
		window: lim.ChallengeWindow, bySource: map[string][]time.Time{}, byGateway: map[[32]byte][]time.Time{},
	}
}

// prune drops the times at or before the cutoff.
func prune(ts []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(ts) && !ts[i].After(cutoff) {
		i++
	}
	return ts[i:]
}

// allow reports whether one more answer fits at now, and records it if it does.
func (l *challengeLimiter) allow(source string, gateway [32]byte, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	l.all = prune(l.all, cutoff)
	src := prune(l.bySource[source], cutoff)
	gw := prune(l.byGateway[gateway], cutoff)
	if len(l.all) >= l.total || len(src) >= l.perSource || len(gw) >= l.perGW {
		l.bySource[source] = src
		l.byGateway[gateway] = gw
		return false
	}
	l.all = append(l.all, now)
	l.bySource[source] = append(src, now)
	l.byGateway[gateway] = append(gw, now)
	return true
}
