package networkvalidator

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/openinfra/network/internal/endpointrecord"
)

// ADR-013 amendment §3: the validator learns a provider's address from its
// endpoint record, read from configured mailboxes. The record is provider-signed
// and verified here (wrong key, chain, expiry or endpoint are refused). The last
// valid record is kept until it expires, so a mailbox outage does not drop a
// provider. The dashboard is a fallback only when no valid record is held.
//
// Refusals: a record whose key is not the account asked for, a provider not
// Verified or Active on the chain (the list the caller passes), an endpoint that
// fails the grammar (EP4), and a private address unless the dev option is set.

const (
	recordReadTimeout = 5 * time.Second
	// maxRecordBody bounds one mailbox reply: a record is at most MaxRecordBytes.
	maxRecordBody = endpointrecord.MaxRecordBytes + 1
)

// ValidEndpoint checks an endpoint for the EP4 grammar: a host and a port in
// 1..65535. A literal address in a private, loopback, link-local or unspecified
// range is refused unless allowPrivate is set (the dev option).
func ValidEndpoint(endpoint string, allowPrivate bool) error {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("endpoint %q is not host:port: %w", endpoint, err)
	}
	if host == "" {
		return errors.New("endpoint has no host")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("endpoint %q has no valid port", endpoint)
	}
	if addr, err := netip.ParseAddr(host); err == nil && !allowPrivate {
		if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
			return fmt.Errorf("endpoint %q is a private address; refused", endpoint)
		}
	}
	return nil
}

// Mailbox is one configured mailbox base URL. Only http:// is accepted (the
// record is public and signed, and the transport is not part of its security).
type Mailbox struct {
	base *url.URL
}

// ParseMailbox checks a mailbox base URL once, at construction.
func ParseMailbox(raw string) (Mailbox, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return Mailbox{}, fmt.Errorf("parse mailbox URL: %w", err)
	}
	if parsed.Scheme != "http" || parsed.Host == "" {
		return Mailbox{}, fmt.Errorf("mailbox URL %q must be an absolute http:// URL", raw)
	}
	return Mailbox{base: parsed}, nil
}

// cachedRecord is the newest valid record held for one account.
type cachedRecord struct {
	record endpointrecord.Record
	wire   []byte
}

// RecordReader resolves an account to its endpoint from the mailboxes.
type RecordReader struct {
	mailboxes    []Mailbox
	genesis      [32]byte
	allowPrivate bool
	http         *http.Client
	now          func() time.Time

	mu    sync.Mutex
	cache map[[32]byte]cachedRecord
}

// NewRecordReader returns a reader for one chain. With no mailbox it resolves
// nothing, and the caller falls back to the dashboard.
func NewRecordReader(mailboxes []Mailbox, genesis [32]byte, allowPrivate bool) *RecordReader {
	return &RecordReader{
		mailboxes:    mailboxes,
		genesis:      genesis,
		allowPrivate: allowPrivate,
		http:         &http.Client{Timeout: recordReadTimeout},
		now:          time.Now,
		cache:        map[[32]byte]cachedRecord{},
	}
}

// Endpoint returns the provider's endpoint from its newest valid record. It
// asks every mailbox, keeps the newest valid record, and falls back to the last
// valid one it held (until that record expires). ok is false when no valid
// record is known: the caller then uses the dashboard. registered reports
// whether the chain lists account as Verified or Active.
func (r *RecordReader) Endpoint(ctx context.Context, account [32]byte, registered bool) (AgentEndpoint, bool) {
	if !registered {
		return AgentEndpoint{}, false
	}
	now := uint64(r.now().Unix())
	// Mailboxes are asked in parallel: one slow mailbox must not use up the
	// challenge's time budget, one after another, before a healthy one answers.
	var wg sync.WaitGroup
	for _, mailbox := range r.mailboxes {
		wg.Add(1)
		go func(mailbox Mailbox) {
			defer wg.Done()
			wire, err := r.fetch(ctx, mailbox, account)
			if err != nil {
				return
			}
			rec, err := endpointrecord.Verify(wire, r.genesis, now)
			if err != nil || rec.ProviderPublicKey != account {
				return
			}
			if ValidEndpoint(rec.Endpoint, r.allowPrivate) != nil {
				return
			}
			r.keep(account, rec, wire)
		}(mailbox)
	}
	wg.Wait()
	r.mu.Lock()
	held, ok := r.cache[account]
	r.mu.Unlock()
	if !ok {
		return AgentEndpoint{}, false
	}
	if now > held.record.SignedAt+endpointrecord.MaxLifetimeSecs {
		r.mu.Lock()
		delete(r.cache, account)
		r.mu.Unlock()
		return AgentEndpoint{}, false
	}
	return AgentEndpoint{
		AgentEndpoint:       held.record.Endpoint,
		PublicKey:           account[:],
		DeclaredIngressMbps: mbps(held.record.IngressKbps),
		DeclaredEgressMbps:  mbps(held.record.EgressKbps),
	}, true
}

// mbps converts a declared kbps figure to whole Mbps, clamped to the int32 the
// challenge code uses, so a huge signed value cannot wrap to a negative one.
func mbps(kbps uint64) int32 {
	v := kbps / 1000
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}

// keep stores rec if it is newer than the one held for the account.
func (r *RecordReader) keep(account [32]byte, rec endpointrecord.Record, wire []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if held, ok := r.cache[account]; ok && rec.SignedAt <= held.record.SignedAt {
		return
	}
	r.cache[account] = cachedRecord{record: rec, wire: append([]byte(nil), wire...)}
}

// fetch GETs one record. A mailbox that has none, or fails, is an error here.
func (r *RecordReader) fetch(ctx context.Context, mailbox Mailbox, account [32]byte) ([]byte, error) {
	target := *mailbox.base
	target.Path = fmt.Sprintf("%s/endpoint-records/%s", trimSlash(target.Path), hex.EncodeToString(account[:]))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := r.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxRecordBody))
		return nil, fmt.Errorf("mailbox answered %d", response.StatusCode)
	}
	return io.ReadAll(io.LimitReader(response.Body, maxRecordBody))
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
