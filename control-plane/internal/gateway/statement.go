package gateway

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
	"github.com/openinfra/network/internal/providerkey"
)

// ErrNoStatement is returned when the relay refuses to return the statement.
var ErrNoStatement = errors.New("gateway: the relay did not return the provider's key statement")

// FetchStatement asks the relay on conn for the statement of the lease's provider, and verifies it as a version 2
// statement. It does NOT pin: a key is pinned only after a probe succeeds with it. The statement must match the
// chain at the probe's finalized head: its genesis, the account, the Ed25519 key in force (chain.Present) and the
// counter (chain.Rotations). The composite signature must verify under both halves, and the composite key must
// hash to fingerprint, the key_fingerprint of the signed lease record. The request expires SignLifetime from now,
// as a challenge does, so a clock a little ahead is not refused.
func FetchStatement(conn io.ReadWriter, t Transport, lease uint64, now time.Time, genesis, account [32]byte, chain providerkey.ChainKey, fingerprint [32]byte) ([]byte, error) {
	if len(t.Key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: the gateway has no transport key, so its request could not be authenticated", ErrProofRefused)
	}
	expires := uint64(now.Add(challengeframe.SignLifetime).Unix())
	req := challengeframe.StatementRequest{GatewayAccount: t.Account, Lease: lease, Expires: expires}
	req.Signature = ed25519.Sign(t.Key, challengeframe.StatementAuthMessage(t.Account, expires, lease))
	b, err := challengeframe.EncodeStatementRequest(req)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	raw, err := challengeframe.ReadStatementReply(conn)
	if err != nil {
		return nil, fmt.Errorf("gateway: read the statement: %w", err)
	}
	if raw == nil {
		return nil, ErrNoStatement
	}
	st, err := providerkey.DecodeV2(raw)
	if err != nil {
		return nil, err
	}
	pub, err := providerkey.VerifyV2(st, chain, genesis, account)
	if err != nil {
		return nil, err
	}
	if Fingerprint(pub) != fingerprint {
		return nil, ErrFingerprintMismatch
	}
	return pub, nil
}
