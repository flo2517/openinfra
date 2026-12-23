package gateway

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// LeaseRecordClient reads a lease's signed endpoint record from a mailbox (ADR-069
// Amendment 3, the signed read). It signs each read with the gateway's transport key.
// It fetches only; the caller verifies the bytes with VerifyLeaseRecord.
//
// The TLS certificate is checked by http.Client as usual (no InsecureSkipVerify).
// Plain http is used only with Dev, and only to a loopback host.
type LeaseRecordClient struct {
	HTTP    *http.Client
	Dev     bool
	Key     ed25519.PrivateKey
	Account [32]byte
	Genesis [32]byte
	// Mailboxes are the public base URLs, in the same normal form the mailbox signs
	// (lower case, no final slash).
	Mailboxes []string
}

// ErrNoRecord is returned when no mailbox serves a record for the lease at the block.
var ErrNoRecord = errors.New("no mailbox served a lease record")

// maxRecordReply bounds the reply: a record is at most leaseRecordWireMaxSize bytes.
const maxRecordReply = 512

// NormalMailbox returns a mailbox URL in the form the mailbox signs.
func NormalMailbox(raw string) string {
	return strings.TrimSuffix(strings.ToLower(raw), "/")
}

// RecordWait is how long Fetch collects answers after it starts, once every mailbox
// has been asked (GC19). An answer that arrives early ends the wait at once.
const RecordWait = time.Second

// Fetch returns the newest verified wire record of lease, read at block. Every mailbox is
// asked at once. Answers are collected until all have arrived or RecordWait has passed,
// and the answer with the highest signed_at that verifies is kept (GC19): a fast mailbox
// with an older record that is still valid does not win.
//
// accept checks one mailbox's answer. It returns the record's signed_at and whether it
// verifies (GC13). A nil accept refuses nothing and ranks every answer equal.
func (c LeaseRecordClient) Fetch(ctx context.Context, lease, block uint64, accept func([]byte) (uint64, bool)) ([]byte, error) {
	if c.HTTP == nil {
		return nil, errors.New("lease record client has no http client")
	}
	if accept == nil {
		accept = func([]byte) (uint64, bool) { return 0, true }
	}
	type answer struct {
		wire []byte
		err  error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan answer, len(c.Mailboxes))
	n := 0
	for _, raw := range c.Mailboxes {
		m := NormalMailbox(raw)
		u, err := url.Parse(m)
		if err != nil || u.Host == "" {
			ch <- answer{err: fmt.Errorf("mailbox %q is not a URL", raw)}
			n++
			continue
		}
		if u.Scheme != "https" && !(c.Dev && u.Scheme == "http" && isLoopbackName(u.Hostname())) {
			ch <- answer{err: fmt.Errorf("mailbox %q is not https", raw)}
			n++
			continue
		}
		n++
		go func(m string) {
			wire, err := c.fetchFrom(ctx, m, lease, block)
			if err == nil {
				if _, ok := accept(wire); !ok {
					err = fmt.Errorf("mailbox %s served a record that does not verify", m)
				}
			}
			ch <- answer{wire: wire, err: err}
		}(m)
	}
	var (
		best     []byte
		bestRank uint64
		last     error
		timer    = time.NewTimer(RecordWait)
	)
	defer timer.Stop()
	for got := 0; got < n; got++ {
		select {
		case a := <-ch:
			if a.err != nil {
				last = a.err
				continue
			}
			rank, _ := accept(a.wire)
			if best == nil || rank > bestRank {
				best, bestRank = a.wire, rank
			}
		case <-timer.C:
			got = n // the wait is over: keep what has verified
		case <-ctx.Done():
			got = n
		}
	}
	if best != nil {
		return best, nil
	}
	if last == nil {
		last = ErrNoRecord
	}
	return nil, fmt.Errorf("%w: %v", ErrNoRecord, last)
}

func (c LeaseRecordClient) fetchFrom(ctx context.Context, m string, lease, block uint64) ([]byte, error) {
	sig := SignLeaseGet(c.Key, c.Genesis, m, lease, c.Account, block)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m+"/lease-endpoint-records/"+strconv.FormatUint(lease, 10), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Openinfra-Gateway", hex.EncodeToString(c.Account[:]))
	req.Header.Set("X-Openinfra-Block", strconv.FormatUint(block, 10))
	req.Header.Set("X-Openinfra-Signature", hex.EncodeToString(sig))
	// GC11: a redirect is not followed. An https mailbox must not send the signed request to
	// a plain address, so a 3xx answer is refused here, not left to the caller's client.
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mailbox %s: %w", m, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mailbox %s answered %d", m, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRecordReply+1))
	if err != nil {
		return nil, fmt.Errorf("mailbox %s: %w", m, err)
	}
	if len(body) > maxRecordReply {
		return nil, fmt.Errorf("mailbox %s: the reply is larger than a record", m)
	}
	return body, nil
}

func isLoopbackName(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
