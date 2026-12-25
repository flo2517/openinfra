package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// logGrantBlockSeconds is the time a finalized block is taken to last when a grant's expiry is turned into
// a time for the mailbox: 3 s a block, plus a tenth.
const logGrantBlockSeconds = 3

// logGrantPartMaxAge is the longest a mailbox keeps a log-grant part (ADR-068 Amendment 2, the mailbox limit).
const logGrantPartMaxAge = tenantobjects.MaxGrantLifetime

// logNotAfter is the mailbox's not_after for a part sent at now: the grant's expiry as a time (blocks left
// x 3 s, plus a tenth), capped at thirty days. The mailbox keeps the part only this long; the grant's
// real limit is its expiry height, which the nodes compare with the finalized height.
func logNotAfter(now time.Time, expiry, finalized uint64) (uint64, error) {
	if finalized >= expiry {
		return 0, fmt.Errorf("the grant expires at block %d and the chain is at %d: nothing to grant", expiry, finalized)
	}
	left := expiry - finalized
	secs := left*logGrantBlockSeconds + left*logGrantBlockSeconds/10
	age := time.Duration(secs) * time.Second
	if age > logGrantPartMaxAge {
		age = logGrantPartMaxAge
	}
	return uint64(now.Add(age).Unix()), nil
}

// logGrantCopy is the copy of the grant saved on disk before anything is sent: the nodes by account and
// address, so the logs can be read again when the provider is gone.
type logGrantCopy struct {
	Lease     uint64         `json:"lease"`
	Genesis   string         `json:"genesis"`
	Expiry    uint64         `json:"expiry_height"`
	Nodes     []logGrantNode `json:"nodes"`
	Body      string         `json:"body"`
	PublicKey string         `json:"public_key"`
	Signature string         `json:"signature"`
}

type logGrantNode struct {
	Account string `json:"account"`
	Address string `json:"address"`
}

// logGrantPlan is everything the grant needs, read before the grant is signed.
type logGrantPlan struct {
	Genesis    [32]byte
	Lease      uint64
	Provider   [32]byte
	LeaseEnd   uint64 // the lease's recorded end, in blocks
	Finalized  uint64
	Now        time.Time
	Records    []storagerecord.Record // verified by the directory
	Want       int
	DayBytes   uint64
	TotalBytes uint64
	Key        *tenantobjects.GrantKey
	Consumer   ed25519.PrivateKey
	Recipient  *hybridkem.PublicKey
	Mailboxes  []string
	CopyPath   string
	Client     *http.Client
	// Clients holds the client of each https mailbox, which verifies it against its own certificate.
	Clients map[string]*http.Client
}

// issueLogGrant signs the write grant for a lease's logs and sends it: it chooses the nodes, saves the copy,
// seals the grant to the provider and PUTs it to every mailbox. The copy is on disk before the first PUT.
// Any failure is returned; the caller takes the after-placement path (exit 4) with the lease id.
func issueLogGrant(ctx context.Context, p logGrantPlan) error {
	if p.DayBytes == 0 || p.TotalBytes == 0 {
		return errors.New("the byte limits must be above zero: a grant is never unlimited")
	}
	if len(p.Mailboxes) == 0 {
		return errors.New("no mailbox to send the grant to")
	}
	nodes, err := chooseLogNodes(p.Records, p.Provider, p.Want)
	if err != nil {
		return err
	}
	expiry := tenantobjects.ExpiryForLeaseEnd(p.LeaseEnd)
	terms := tenantobjects.WriteTerms{
		Genesis:       p.Genesis,
		Lease:         p.Lease,
		Agent:         p.Provider,
		Streams:       tenantobjects.WriteStreamStdout | tenantobjects.WriteStreamStderr,
		MaxDayBytes:   p.DayBytes,
		MaxTotalBytes: p.TotalBytes,
		ExpiryHeight:  expiry,
	}
	for _, n := range nodes {
		terms.Nodes = append(terms.Nodes, n.Account)
	}
	if err := tenantobjects.CheckWriteNodes(terms, p.Provider); err != nil {
		return err
	}
	grant, err := tenantobjects.SignWriteGrant(p.Key, terms)
	if err != nil {
		return err
	}

	// The copy first: a grant that was sent but not saved could not be found again.
	cp := logGrantCopy{
		Lease:     p.Lease,
		Genesis:   hex.EncodeToString(p.Genesis[:]),
		Expiry:    expiry,
		Body:      hex.EncodeToString(grant.Body),
		PublicKey: hex.EncodeToString(grant.PublicKey),
		Signature: hex.EncodeToString(grant.Signature),
	}
	for _, n := range nodes {
		cp.Nodes = append(cp.Nodes, logGrantNode{Account: hex.EncodeToString(n.Account[:]), Address: n.Address})
	}
	blob, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("encode the grant copy: %w", err)
	}
	if err := os.WriteFile(p.CopyPath, blob, 0o600); err != nil {
		return fmt.Errorf("save the grant copy to %s: %w", p.CopyPath, err)
	}

	notAfter, err := logNotAfter(p.Now, expiry, p.Finalized)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(map[string]string{
		"body":       cp.Body,
		"public_key": cp.PublicKey,
		"signature":  cp.Signature,
	})
	if err != nil {
		return fmt.Errorf("encode the grant: %w", err)
	}
	sealed, err := sealLogGrant(p.Recipient, p.Genesis, p.Lease, plain)
	if err != nil {
		return err
	}
	frame, signature := buildLogGrantFrame(p.Consumer, p.Genesis, p.Lease, notAfter, sealed)

	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	accepted := 0
	for _, mailbox := range p.Mailboxes {
		mailboxClient := client
		if own := p.Clients[mailbox]; own != nil {
			mailboxClient = own
		}
		status, err := putLogGrantPart(ctx, mailboxClient, mailbox, p.Lease, frame, signature)
		if err != nil || status < 200 || status >= 300 {
			return fmt.Errorf("mailbox %s did not take the grant (status %d, err %v)", mailbox, status, err)
		}
		accepted++
	}
	if accepted == 0 {
		return errors.New("no mailbox took the grant")
	}
	return nil
}
