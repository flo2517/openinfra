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
	"strings"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantlogs"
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
	// Observation is the observation public key inside the sealed grant, hex: the frame itself does not show it.
	Observation string `json:"observation_key,omitempty"`
	// Frame and FrameSignature are the frame as it was sent, hex, and NotAfter its not_after. A grant that is still
	// valid is sent again as these bytes, not signed again.
	Frame          string `json:"frame,omitempty"`
	FrameSignature string `json:"frame_signature,omitempty"`
	NotAfter       uint64 `json:"not_after,omitempty"`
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
	Streams    uint8
	Key        *tenantobjects.GrantKey
	// Consumer signs the frame: the key in force of Account, the lease's account.
	Consumer  ed25519.PrivateKey
	Account   [32]byte
	Recipient *hybridkem.PublicKey
	// Observation is the tenant's observation public key: the Agent seals the logs to it.
	Observation *hybridkem.PublicKey
	Mailboxes   []string
	CopyPath    string
	// RecordPath is the lease record. It is written, with the lease and the chosen nodes, before the grant is sent.
	RecordPath string
	// Resend is the copy of a grant that is still valid: it is sent again as the bytes it was sent as.
	Resend *logGrantCopy
	// PrevNotAfter is the not_after of the grant the copy holds: a renewal goes past it.
	PrevNotAfter uint64
	Client       *http.Client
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
	if p.Resend != nil {
		frame, err := hex.DecodeString(p.Resend.Frame)
		if err != nil || len(frame) == 0 {
			return errors.New("the grant copy holds no sent frame: pass --renew to sign a new grant")
		}
		signature, err := hex.DecodeString(p.Resend.FrameSignature)
		if err != nil || len(signature) == 0 {
			return errors.New("the grant copy holds no frame signature: pass --renew to sign a new grant")
		}
		return putLogGrant(ctx, p, frame, signature)
	}
	// A lease keeps the nodes it already has: the logs written under an earlier grant are on them, and a
	// renewal or a rerun must not move the lease to other operators. Only a lease with no nodes yet draws.
	ordered, err := nodesForLease(p)
	if err != nil {
		return err
	}
	nodes, err := chooseLogNodes(ordered, p.Provider, p.Want)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		fmt.Fprintf(os.Stderr, "storage node for this grant: account %x\n", n.Account)
	}
	if err := writeLeaseRecord(p, nodes); err != nil {
		return err
	}
	expiry := tenantobjects.ExpiryForLeaseEnd(p.LeaseEnd)
	terms := tenantobjects.WriteTerms{
		Genesis:       p.Genesis,
		Lease:         p.Lease,
		Agent:         p.Provider,
		Streams:       grantStreams(p.Streams),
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

	notAfter, err := logNotAfter(p.Now, expiry, p.Finalized)
	if err != nil {
		return err
	}
	// A renewal goes past the grant it replaces, so the mailbox never keeps the old part longer than the new one.
	if notAfter <= p.PrevNotAfter {
		notAfter = p.PrevNotAfter + 1
	}
	plain, err := encodeLogGrantPart(notAfter, grant, nodes, p.Observation)
	if err != nil {
		return err
	}
	sealed, err := sealLogGrant(p.Recipient, p.Genesis, p.Lease, plain)
	if err != nil {
		return err
	}
	frame, signature := buildLogGrantFrame(p.Consumer, p.Genesis, p.Lease, notAfter, sealed)

	// The copy first: a grant that was sent but not saved could not be found again.
	cp := logGrantCopy{
		Frame:          hex.EncodeToString(frame),
		FrameSignature: hex.EncodeToString(signature),
		NotAfter:       notAfter,
		Observation:    hex.EncodeToString(p.Observation.Bytes()),
		Lease:          p.Lease,
		Genesis:        hex.EncodeToString(p.Genesis[:]),
		Expiry:         expiry,
		Body:           hex.EncodeToString(grant.Body),
		PublicKey:      hex.EncodeToString(grant.PublicKey),
		Signature:      hex.EncodeToString(grant.Signature),
	}
	for _, n := range nodes {
		cp.Nodes = append(cp.Nodes, logGrantNode{Account: hex.EncodeToString(n.Account[:]), Address: n.Address})
	}
	// A renewal replaces the copy, so the nodes the copy named before stay in it: the logs written under
	// the earlier grant are on those nodes, and their addresses must not be lost with the old copy.
	if prior, found, err := readGrantCopy(p.CopyPath); err != nil {
		return err
	} else if found && prior.Lease == cp.Lease && prior.Genesis == cp.Genesis {
		cp.Nodes = mergeCopyNodes(prior.Nodes, cp.Nodes)
	}
	blob, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("encode the grant copy: %w", err)
	}
	if err := writeFileDurable(p.CopyPath, blob); err != nil {
		return fmt.Errorf("save the grant copy to %s: %w", p.CopyPath, err)
	}

	return putLogGrant(ctx, p, frame, signature)
}

// putLogGrant PUTs the frame to every mailbox and gives one result per mailbox. A mailbox that refuses does not stop
// the others: the grant is complete only when every mailbox took it, and any other result is an error that names it.
func putLogGrant(ctx context.Context, p logGrantPlan, frame, signature []byte) error {
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	var refused []string
	for _, mailbox := range p.Mailboxes {
		mailboxClient := client
		if own := p.Clients[mailbox]; own != nil {
			mailboxClient = own
		}
		status, err := putLogGrantPart(ctx, mailboxClient, mailbox, p.Lease, frame, signature)
		if err != nil || status < 200 || status >= 300 {
			fmt.Fprintf(os.Stderr, "mailbox %s: did not take the grant (status %d, err %v)\n", mailbox, status, err)
			refused = append(refused, mailbox)
			continue
		}
		fmt.Fprintf(os.Stdout, "mailbox %s: took the grant\n", mailbox)
	}
	if len(refused) > 0 {
		return fmt.Errorf("%d of %d mailboxes did not take the grant: %s", len(refused), len(p.Mailboxes), strings.Join(refused, ", "))
	}
	return nil
}

// nodesForLease is the order the grant chooses its nodes from: the lease's present nodes, then those of its
// earlier grants, both while still listed, then a random draw of the others, which replaces a node that is
// gone or fills a grant that wants more. A lease with no recorded node is all draw.
func nodesForLease(p logGrantPlan) ([]storagerecord.Record, error) {
	drawn, err := shuffledRecords(p.Records)
	if err != nil {
		return nil, err
	}
	if p.RecordPath == "" {
		return drawn, nil
	}
	if _, err := os.Stat(p.RecordPath); errors.Is(err, os.ErrNotExist) {
		return drawn, nil
	} else if err != nil {
		return nil, fmt.Errorf("read the lease record %s: %w", p.RecordPath, err)
	}
	rec, err := tenantlogs.Load(p.RecordPath)
	if err != nil {
		return nil, fmt.Errorf("the lease record %s is not usable, no grant made: %w", p.RecordPath, err)
	}
	earlier, err := rec.AllNodes()
	if err != nil {
		return nil, err
	}
	if len(earlier) == 0 {
		return drawn, nil
	}
	present, err := rec.Nodes()
	if err != nil {
		return nil, err
	}
	byAccount := map[string]storagerecord.Record{}
	for _, r := range p.Records {
		byAccount[hex.EncodeToString(r.Account[:])] = r
	}
	var out []storagerecord.Record
	for _, n := range present.Nodes {
		if r, listed := byAccount[n.Account]; listed {
			out = append(out, r)
		} else {
			fmt.Fprintf(os.Stderr, "note: the node of account %s, which holds logs of this lease, is not listed now; another takes its place in this grant\n", n.Account)
		}
	}
	for _, n := range earlier {
		if r, listed := byAccount[n.Account]; listed {
			out = append(out, r)
		}
	}
	return append(out, drawn...), nil // chooseLogNodes takes each account once
}

// writeLeaseRecord makes the lease record durable before the grant is sent. A new record gets the lease
// (entry 0, with the genesis it was read under) and the chosen nodes. A record that exists must name this
// lease, provider, key and genesis; a node set that differs from its last one is appended, and nothing is overwritten
// or shortened. A rerun that finds the same nodes writes nothing.
func writeLeaseRecord(p logGrantPlan, nodes []storagerecord.Record) error {
	if p.RecordPath == "" {
		return errors.New("no lease record path: the record is written before the grant is sent")
	}
	lease := tenantlogs.LeaseBody{
		LeaseID:    p.Lease,
		Provider:   hex.EncodeToString(p.Provider[:]),
		GrantKeyID: p.Key.ID(),
		Consumer:   hex.EncodeToString(p.Account[:]),
		Genesis:    hex.EncodeToString(p.Genesis[:]),
	}
	items := make([]tenantlogs.NodeItem, 0, len(nodes))
	for _, n := range nodes {
		items = append(items, tenantlogs.NodeItem{Account: hex.EncodeToString(n.Account[:]), HostPort: n.Address})
	}
	if _, err := os.Stat(p.RecordPath); errors.Is(err, os.ErrNotExist) {
		if err := tenantlogs.Create(p.RecordPath, lease); err != nil {
			return fmt.Errorf("write the lease record %s: %w", p.RecordPath, err)
		}
	} else if err != nil {
		return fmt.Errorf("read the lease record %s: %w", p.RecordPath, err)
	}
	rec, err := tenantlogs.Load(p.RecordPath)
	if err != nil {
		return fmt.Errorf("the lease record %s is not usable, no grant made: %w", p.RecordPath, err)
	}
	have, err := rec.Lease()
	if err != nil {
		return err
	}
	// After the account changed its key, the record still names the grant key it was made with.
	if [32]byte(p.Consumer.Public().(ed25519.PublicKey)) != p.Account {
		have.GrantKeyID = lease.GrantKeyID
	}
	if have != lease {
		return fmt.Errorf("the lease record %s is for another lease, provider, key or genesis: no grant made", p.RecordPath)
	}
	last, err := rec.Nodes()
	if err == nil && sameNodeItems(last.Nodes, items) {
		return nil
	}
	entry, err := tenantlogs.NewEntry(tenantlogs.KindNodes, tenantlogs.NodesBody{Nodes: items})
	if err != nil {
		return err
	}
	if err := tenantlogs.Append(p.RecordPath, entry); err != nil {
		return fmt.Errorf("record the nodes in %s: %w", p.RecordPath, err)
	}
	return nil
}

func sameNodeItems(a, b []tenantlogs.NodeItem) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// grantStreams is the mask a grant covers. A parameter set that names none gets the default, stdout and stderr:
// metrics are never granted unless the mask asks for them.
func grantStreams(mask uint8) uint8 {
	if mask == 0 {
		return tenantobjects.WriteStreamStdout | tenantobjects.WriteStreamStderr
	}
	return mask
}

// mergeCopyNodes keeps every node of the earlier copy, in its order, and adds the nodes of the new grant that it
// did not name. A node is the same when its account is the same; its address is then the new grant's, because a
// node may have moved since.
func mergeCopyNodes(earlier, current []logGrantNode) []logGrantNode {
	at := make(map[string]int, len(earlier)+len(current))
	merged := make([]logGrantNode, 0, len(earlier)+len(current))
	for _, group := range [][]logGrantNode{earlier, current} {
		for _, n := range group {
			if i, seen := at[n.Account]; seen {
				merged[i] = n
				continue
			}
			at[n.Account] = len(merged)
			merged = append(merged, n)
		}
	}
	return merged
}
