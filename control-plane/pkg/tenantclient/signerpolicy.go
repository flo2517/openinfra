package tenantclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/signerstatement"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// ErrNotEnforcing is the one refusal a customer sees when the provider cannot be shown to enforce
// image signers: a missing, expired, invalid or contradictory statement, or a provider that is not
// registered. ADR-052 amendment 2: no answer, or an unclear one, means the tool refuses and pays nothing.
var ErrNotEnforcing = errors.New("this provider does not enforce image signers, so the policy is refused before payment")

// BuildSignerPolicy builds the signer policy of a spec: mode "any" or "all", one to four distinct signer
// key ids (the BLAKE2b-256 of each signer's composite public key).
func BuildSignerPolicy(mode string, ids [][32]byte) (*agentv1.ImageSignerPolicy, error) {
	var m agentv1.ImageSignerPolicy_Mode
	switch mode {
	case "any":
		m = agentv1.ImageSignerPolicy_MODE_ANY
	case "all":
		m = agentv1.ImageSignerPolicy_MODE_ALL
	default:
		return nil, fmt.Errorf("--signer-mode must be any or all, got %q", mode)
	}
	if len(ids) == 0 || len(ids) > 4 {
		return nil, fmt.Errorf("--signer-key-ids must name one to four signers, got %d", len(ids))
	}
	out := &agentv1.ImageSignerPolicy{Mode: m}
	for i, id := range ids {
		for _, earlier := range ids[:i] {
			if earlier == id {
				return nil, errors.New("--signer-key-ids names a signer twice")
			}
		}
		out.SignerKeyIds = append(out.SignerKeyIds, append([]byte(nil), id[:]...))
	}
	return out, nil
}

// CheckSignerPolicy decides, before payment, whether a spec's signer policy can be met and the provider
// is shown to enforce it. It refuses unless: the tenant's own image key is one of the named signers
// (tenantctl signs with one image key, so an "all" policy must name only that signer); the provider's
// signer statement is served by every mailbox listed, verifies under the provider's registered Ed25519
// key, binds to this chain and account, is valid now, and says it enforces. Missing, expired, invalid or
// contradictory answers refuse with ErrNotEnforcing.
// CheckSignerPolicy asks every mailbox for the provider's signer statement. The statement is signed by the
// provider, so a mailbox can only withhold it or serve an older one: the check accepts as soon as a majority
// of the mailboxes asked return a valid, unexpired, enforcing statement. A valid statement that says the
// provider does not enforce refuses, whatever the others say. The mailboxes that did not answer with a valid
// statement are returned, so the caller can name them.
func CheckSignerPolicy(ctx context.Context, httpc *http.Client, policy *agentv1.ImageSignerPolicy,
	tenantKeyID [32]byte, providerKey, account, genesis [32]byte, mailboxes []string, now uint64) (unanswered []string, err error) {
	if policy == nil {
		return nil, nil
	}
	named := false
	for _, id := range policy.SignerKeyIds {
		if bytes.Equal(id, tenantKeyID[:]) {
			named = true
		}
	}
	if !named {
		return nil, errors.New("the tenant's image key is not one of the signers the policy names: the spec would be refused for lack of a valid signature")
	}
	if policy.Mode == agentv1.ImageSignerPolicy_MODE_ALL && len(policy.SignerKeyIds) != 1 {
		return nil, errors.New("an all policy names several signers, and tenantctl signs with one image key: name only that signer, or use any")
	}
	if len(mailboxes) == 0 {
		return nil, fmt.Errorf("%w: pass --signer-statement-mailboxes so the provider's statement can be read", ErrNotEnforcing)
	}
	if httpc == nil {
		httpc = &http.Client{}
	}
	enforcing := 0
	var newest *signerstatement.Statement
	for _, mailbox := range mailboxes {
		statement, err := fetchSignerStatement(ctx, httpc, mailbox, providerKey)
		if err != nil {
			unanswered = append(unanswered, mailbox)
			continue
		}
		parsed, err := signerstatement.Verify(providerKey[:], genesis, account, now, statement)
		if err != nil {
			unanswered = append(unanswered, mailbox)
			continue
		}
		if parsed.Enforces {
			enforcing++
		}
		if newest == nil || parsed.Issued > newest.Issued {
			p := parsed
			newest = &p
		} else if parsed.Issued == newest.Issued && parsed.Enforces != newest.Enforces {
			return unanswered, fmt.Errorf("%w: two valid statements issued at the same time disagree (%s)", ErrNotEnforcing, mailbox)
		}
	}
	// The newest valid statement decides: a newer "no" refuses whatever the count, and an older "no" is
	// superseded by a newer "yes". A "yes" still needs a majority of the mailboxes asked.
	if newest == nil {
		return unanswered, fmt.Errorf("%w: no mailbox returned a valid statement", ErrNotEnforcing)
	}
	if !newest.Enforces {
		return unanswered, fmt.Errorf("%w: the newest valid statement says the provider does not enforce", ErrNotEnforcing)
	}
	if enforcing*2 <= len(mailboxes) {
		return unanswered, fmt.Errorf("%w: only %d of %d mailboxes returned a valid enforcing statement; a majority is needed", ErrNotEnforcing, enforcing, len(mailboxes))
	}
	return unanswered, nil
}

// TenantSignerKeyID is the signer key id of a tenant's image key: the BLAKE2b-256 of its composite public key.
func TenantSignerKeyID(publicKey []byte) [32]byte {
	return compositesig.ShortID(publicKey)
}

func fetchSignerStatement(ctx context.Context, httpc *http.Client, mailbox string, providerKey [32]byte) ([]byte, error) {
	url := strings.TrimSuffix(mailbox, "/") + "/signer-statements/" + hex.EncodeToString(providerKey[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the mailbox %s did not answer: %w", mailbox, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the mailbox %s answered %d, not a statement", mailbox, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(signerstatement.MaxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("the mailbox %s: %w", mailbox, err)
	}
	if len(body) > signerstatement.MaxBytes {
		return nil, fmt.Errorf("the mailbox %s sent more than a statement can be", mailbox)
	}
	return body, nil
}
