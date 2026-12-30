package ingressrelay

import (
	"context"
	"net"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
)

// StatementAnswerer is the Agent side of a statement request: it returns the provider's key statement
// (statement-wire.md) for a lease it runs, to a gateway whose signature was verified here. A nil result
// with an error is a refusal.
type StatementAnswerer interface {
	Statement(ctx context.Context, lease uint64, gateway [32]byte, expires uint64) ([]byte, error)
}

// answerStatement serves one statement request. Nothing is asked of the Agent until the request names
// a line this relay holds on the port it came to, its gateway's signature verifies, and the statement budgets admit it.
func (r *Relay) answerStatement(c net.Conn, prefix string, localPort int) {
	_ = c.SetDeadline(time.Now().Add(r.lim.ChallengeTimeout))
	req, err := challengeframe.ReadStatementRequestAfterKind(c)
	if err != nil {
		c.Close()
		return
	}
	now := time.Now()
	if req.Expires <= uint64(now.Unix()) || req.Expires > uint64(now.Add(challengeframe.StatementMaxLifetime).Unix()) {
		c.Close()
		return
	}
	r.mu.Lock()
	e, ok := r.entries[lineKey{lease: req.Lease, gateway: req.GatewayAccount}]
	var line Line
	if ok {
		line = e.line
	}
	lost := r.lost
	r.mu.Unlock()
	if !ok || lost || hostPortNumber(line.HostPort) != localPort || (line.Expires != 0 && now.Unix() >= line.Expires) {
		c.Close()
		return
	}
	if !challengeframe.VerifyStatementRequest(line.GatewayKey, req) {
		c.Close()
		return
	}
	answerer, ok := r.checker.(StatementAnswerer)
	if !ok || !r.statements.allow(prefix, req.GatewayAccount, req.Signature, req.Expires, now) {
		c.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.lim.ChallengeAnswerTimeout)
	stmt, err := answerer.Statement(ctx, req.Lease, req.GatewayAccount, req.Expires)
	cancel()
	var out []byte
	if err == nil && len(stmt) == challengeframe.StatementLen {
		out, err = challengeframe.EncodeStatementReply(stmt)
	}
	if err != nil || out == nil {
		out, _ = challengeframe.EncodeStatementReply(nil)
	}
	_ = c.SetWriteDeadline(time.Now().Add(r.lim.ChallengeTimeout))
	_, _ = c.Write(out)
	c.Close()
}
