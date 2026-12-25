package networkvalidator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/endpointrecord"
	"github.com/openinfra/network/internal/pki"
)

// ADR-013 amendment §3: the validator learns a provider's address from its
// endpoint record, read from configured mailboxes. The record is provider-signed
// and verified here (wrong key, chain or endpoint are refused). The newest valid
// record is kept, and after it expires it is still returned, marked expired: a
// provider that stops publishing keeps its last address, and the dashboard never
// replaces a record that was once held. The dashboard answers only for a
// provider that never had a record (SourceNone).
//
// The endpoint in a record is host:port (RR1): a DNS name or an IP literal, no
// scheme, no path. The dial resolves a name once and dials only addresses that
// pass addressAllowed (RR3).

const (
	// recordReadTimeout is one deadline for all mailboxes together (RR5).
	recordReadTimeout = 5 * time.Second
	// recentRecordWindow: a held record signed this recently is returned without a
	// new read, so a round does not re-read every mailbox for every provider (RR5).
	recentRecordWindow = 5 * time.Minute
	// maxRecordBody bounds one mailbox reply: a record is at most MaxRecordBytes.
	maxRecordBody = endpointrecord.MaxRecordBytes + 1
)

// EndpointSource says what an endpoint answer is based on.
type EndpointSource int

const (
	// SourceNone: no valid record was ever held for the account. The caller may ask
	// the dashboard.
	SourceNone EndpointSource = iota
	// SourceRecord: a valid, unexpired record.
	SourceRecord
	// SourceExpired: the last valid record, past its expiry. It is still the answer
	// and the dashboard does not replace it.
	SourceExpired
	// SourceNotLive: the chain does not list the account as Verified or Active.
	// There is no endpoint to dial.
	SourceNotLive
	// SourceUnanswered: no record is held, and the mailboxes that count did not give
	// an answer that settles the question (one was down, timed out, failed, or served
	// a record that does not verify). Nothing is scored (RR9b, RR9d).
	SourceUnanswered
	// SourceRefused: no usable record is held, but the provider itself signed a
	// record that verifies (signature, key, chain, time) and fails the endpoint rule.
	// That is the provider's answer, scored as a failed challenge (RR9c).
	SourceRefused
)

// MailboxSilentAfter (RR9d): a mailbox that has not given a usable answer for this
// long is left out of the count, with an error log, so one dead mailbox cannot keep
// every provider without a record unscored. Before that it counts, and its failure
// blocks the verdict for that read.
const MailboxSilentAfter = 10 * time.Minute

// AllowSingleMailboxVerdicts lets one configured mailbox give "none" and refused
// verdicts (RR10b). Off by default: a restarted single mailbox would otherwise score
// every live provider failing.
func (r *RecordReader) AllowSingleMailboxVerdicts() { r.singleMailboxVerdicts = true }

// minRecordMailboxes (RR9d, RR9e, HT2): a "no record" or refused verdict needs
// counted mailboxes of at least this many parties, every counted one answering 404
// for "no record", and no counted mailbox failing in the same read. Only
// AllowSingleMailboxVerdicts, a test setting, lets one party decide.
const minRecordMailboxes = 2

// mailboxOutcome is what one mailbox said in one read.
type mailboxOutcome int

const (
	outcomeFailed  mailboxOutcome = iota // down, timed out, a bad status, or a record that does not verify
	outcomeMissing                       // 404: no record for this account
	outcomeRefused                       // the provider's own record that fails the endpoint rule (RR9c)
	outcomeRecord                        // a usable record of the provider's, kept
)

// errNoRecord: a mailbox answered 404 for the account: it has no record for it.
var errNoRecord = errors.New("mailbox has no record for this account")

// ValidEndpoint checks an endpoint for the EP4 grammar: host:port, where the host
// is an IP literal or a DNS name of letter-digit-hyphen labels that is not made
// only of digits and dots, and the port is 1..65535. A literal in a range that is
// not public is refused unless allowPrivate is set (the dev option).
func ValidEndpoint(endpoint string, allowPrivate bool) error {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("endpoint %q is not host:port: %w", endpoint, err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("endpoint %q has no valid port", endpoint)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.String() != host {
			return fmt.Errorf("endpoint %q is not a canonical address", endpoint)
		}
		if !addressAllowed(addr, allowPrivate) {
			return fmt.Errorf("endpoint %q is not a public address; refused", endpoint)
		}
		return nil
	}
	if !isDNSName(host) {
		return fmt.Errorf("endpoint %q has a host that is neither an address nor a DNS name", endpoint)
	}
	return nil
}

// isDNSName: letter-digit-hyphen labels, no leading or trailing hyphen, and not
// made only of digits and dots (so "127.1" or "2130706433" is not a name).
func isDNSName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	allDigitsAndDots := true
	for i := 0; i < len(host); i++ {
		if (host[i] < '0' || host[i] > '9') && host[i] != '.' {
			allDigitsAndDots = false
			break
		}
	}
	if allDigitsAndDots {
		return false
	}
	start := 0
	for i := 0; i <= len(host); i++ {
		if i < len(host) && host[i] != '.' {
			c := host[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
			continue
		}
		label := host[start:i]
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		start = i + 1
	}
	return true
}

// addressAllowed is the range rule for every address the validator dials (RR3):
// only public unicast addresses, with no IPv4-mapped form and no IPv6 form that
// embeds an IPv4 address. allowPrivate (the dev option) admits any address.
func addressAllowed(addr netip.Addr, allowPrivate bool) bool {
	if allowPrivate {
		return true
	}
	if addr.Is4In6() {
		return false
	}
	if addr.Is6() {
		for _, embeds := range []string{"64:ff9b::/96", "2002::/16", "::/96"} { // NAT64, 6to4, IPv4-compatible
			if netip.MustParsePrefix(embeds).Contains(addr) {
				return false
			}
		}
	}
	if addr.Is4() {
		for _, deny := range []string{
			"0.0.0.0/8", "100.64.0.0/10", "240.0.0.0/4", "255.255.255.255/32",
		} {
			if netip.MustParsePrefix(deny).Contains(addr) {
				return false
			}
		}
	}
	return !(addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified())
}

// AddressAllowed exposes the range rule to the dial (RR3).
func AddressAllowed(addr netip.Addr, allowPrivate bool) bool {
	return addressAllowed(addr, allowPrivate)
}

// Mailbox is one configured mailbox base URL: https://, or http:// on a dev run.
// A record is signed, but a mailbox's "no record" answer is not, and it lowers a
// provider's score: the transport is what authenticates it (RR9f).
type Mailbox struct {
	base *url.URL
	// http reaches this mailbox alone, and verifies it with its own authorities (HT2).
	http *http.Client
	// authorities are the SHA-256 of the public keys of those authorities.
	authorities [][32]byte
	// operator is who runs it, from the network's published list.
	operator string
}

// String is the mailbox's base URL, for logs. It never shows userinfo (RR10).
func (m Mailbox) String() string { return m.base.Redacted() }

// ParseMailbox checks a mailbox base URL once, at construction. http:// is accepted
// only when allowHTTP is set, a dev setting. No error quotes the URL, since a
// malformed one can hold a password anywhere (RR9g): the caller names the entry.
func ParseMailbox(raw string, allowHTTP bool) (Mailbox, error) {
	parsed, err := url.Parse(raw)
	switch {
	case err != nil:
		// url.Error quotes the URL.
		return Mailbox{}, errors.New("the mailbox URL does not parse")
	case parsed.User != nil:
		// RR10: credentials in a mailbox URL would reach logs and proxies; refuse them.
		return Mailbox{}, errors.New("the mailbox URL must not contain credentials")
	case parsed.RawQuery != "" || parsed.Fragment != "":
		return Mailbox{}, errors.New("the mailbox URL must not contain a query or a fragment")
	case parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http"):
		return Mailbox{}, errors.New("the mailbox URL must be an absolute https:// URL")
	case parsed.Scheme == "http" && !allowHTTP:
		return Mailbox{}, errors.New("the mailbox URL is http://: use https://, or set VALIDATOR_ALLOW_HTTP_MAILBOXES=true for a dev run")
	}
	mailbox := Mailbox{base: parsed}
	mailbox.trust(nil)
	return mailbox, nil
}

// cachedRecord is the newest valid record held for one account.
type cachedRecord struct {
	record endpointrecord.Record
	wire   []byte
	// counter is the key counter the record was read under.
	counter uint64
}

// RecordReader resolves an account to its endpoint from the mailboxes.
type RecordReader struct {
	keys map[[32]byte][32]byte
	// counters is each account's key counter, read with its key at one finalized head.
	counters map[[32]byte]uint64
	// head is the finalized head the held signing keys were read at: an older list is not taken.
	head      uint64
	mailboxes []Mailbox
	// parties is the party of each mailbox, by index, on the whole list: a silent
	// mailbox still ties the two it links (RR17).
	parties      []int
	genesis      [32]byte
	allowPrivate bool
	now          func() time.Time

	mu    sync.Mutex
	cache map[[32]byte]cachedRecord
	// since is the time the reader first looked (RR9d): a mailbox that has never
	// answered is silent since then.
	since time.Time
	// answeredAt is when each mailbox, by index, last gave a usable answer (RR9d).
	answeredAt map[int]time.Time
	// excludedLogged is when each mailbox was last logged as left out (RR9d).
	excludedLogged map[int]time.Time
	// singleMailboxVerdicts (RR10b): with exactly one configured mailbox, a "none" or
	// refused verdict needs this explicit switch.
	singleMailboxVerdicts bool
	// readAt is the time of the last read that returned a valid record for the
	// account (RR5b). The recent-record shortcut keys on it, not on the record's
	// signed_at: a record signed hours ago is still a fresh read when it arrived
	// a moment ago, and a stale one is read again.
	readAt map[[32]byte]time.Time
}

// TLS reports whether the mailbox is reached over https.
func (m Mailbox) TLS() bool { return m.base.Scheme == "https" }

// NewRecordReader returns a reader for one chain. With no mailbox it resolves
// nothing, and the caller falls back to the dashboard only for SourceNone.
func NewRecordReader(mailboxes []Mailbox, genesis [32]byte, allowPrivate bool) *RecordReader {
	return &RecordReader{
		mailboxes:      mailboxes,
		parties:        partiesOf(mailboxes),
		genesis:        genesis,
		allowPrivate:   allowPrivate,
		now:            time.Now,
		cache:          map[[32]byte]cachedRecord{},
		readAt:         map[[32]byte]time.Time{},
		answeredAt:     map[int]time.Time{},
		excludedLogged: map[int]time.Time{},
	}
}

// mailboxTransport verifies an https mailbox against roots alone, with ADR-048's
// rules: TLS 1.3, X25519 key exchange, Ed25519 certificates. The system roots are
// not used: they would let any public authority vouch for a mailbox, and the
// certificates they issue are on the NIST curves ADR-048 prohibits.
func mailboxTransport(roots *x509.CertPool) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pki.CurvePreferences(),
		RootCAs:          roots,
		VerifyConnection: pki.RequireEd25519Leaf,
	}
	return transport
}

// TrustCAs sets the PEM certificates this mailbox, and no other, is verified with.
// Until then an https mailbox is refused at the handshake.
func (m *Mailbox) TrustCAs(pemBundle []byte) error {
	var certificates []*x509.Certificate
	for block, rest := pem.Decode(pemBundle); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return errors.New("the mailbox CA file holds a certificate that does not parse")
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return errors.New("the mailbox CA file holds no PEM certificate")
	}
	m.trust(certificates)
	return nil
}

func (m *Mailbox) trust(certificates []*x509.Certificate) {
	roots := x509.NewCertPool()
	m.authorities = nil
	for _, certificate := range certificates {
		roots.AddCert(certificate)
		m.authorities = append(m.authorities, sha256.Sum256(certificate.RawSubjectPublicKeyInfo))
	}
	m.http = &http.Client{
		Timeout:   recordReadTimeout,
		Transport: mailboxTransport(roots),
		// RR5: a mailbox cannot send the GET somewhere else. A redirect is
		// answered as the 3xx it is, which is not a record.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// SetSigningKeys takes the key each live provider signs with, from one
// finalized read. A record is fetched under that key and must be signed by it:
// after a rotation the old key's record is no longer used (ADR-049 Amendment 6).
// A list at an older head than the one held is not taken: the keys stay as they
// were, so no record is fetched under a key that has been replaced.
func (r *RecordReader) SetSigningKeys(list blockchainbridge.LiveList) {
	keys := make(map[[32]byte][32]byte, len(list.Live))
	counters := make(map[[32]byte]uint64, len(list.Live))
	for account, provider := range list.Live {
		keys[account] = provider.Key
		counters[account] = provider.Rotations
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if list.Head < r.head {
		return
	}
	r.keys = keys
	r.counters = counters
	r.head = list.Head
}

// signingKey is the key account signs with: the account when none was read.
// The caller holds r.mu.
func (r *RecordReader) signingKey(account [32]byte) [32]byte {
	if key, ok := r.keys[account]; ok {
		return key
	}
	return account
}

// keyCounter is the key counter account has in force: zero when none was read. The caller holds r.mu.
func (r *RecordReader) keyCounter(account [32]byte) uint64 {
	return r.counters[account]
}

// Endpoint returns the provider's endpoint. registered reports whether the chain
// lists account as Verified or Active. A recent held record is returned without a
// read; otherwise every mailbox is asked in parallel under one deadline, and the
// newest valid record is kept.
func (r *RecordReader) Endpoint(ctx context.Context, account [32]byte, registered bool) (AgentEndpoint, EndpointSource) {
	return r.lookup(ctx, account, registered, false)
}

// Refresh is Endpoint without the recent-record shortcut: one fresh read, used
// once after the Agent's key does not match its pin (RR4).
func (r *RecordReader) Refresh(ctx context.Context, account [32]byte, registered bool) (AgentEndpoint, EndpointSource) {
	return r.lookup(ctx, account, registered, true)
}

func (r *RecordReader) lookup(ctx context.Context, account [32]byte, registered bool, force bool) (AgentEndpoint, EndpointSource) {
	if !registered {
		return AgentEndpoint{}, SourceNotLive
	}
	now := uint64(r.now().Unix())
	r.mu.Lock()
	if r.since.IsZero() {
		r.since = r.now()
	}
	r.mu.Unlock()
	r.mu.Lock()
	key := r.signingKey(account)
	counter := r.keyCounter(account)
	held, have := r.cache[account]
	// A held record is used only while its key and counter are the ones in force.
	if have && (held.record.ProviderPublicKey != key || held.counter != counter) {
		delete(r.cache, account)
		delete(r.readAt, account)
		have = false
	}
	lastRead, read := r.readAt[account]
	r.mu.Unlock()
	if have && read && !force && r.now().Before(lastRead.Add(recentRecordWindow)) {
		return r.answer(account, held, now)
	}

	if len(r.mailboxes) == 0 {
		return AgentEndpoint{}, SourceNone
	}
	readCtx, cancel := context.WithTimeout(ctx, recordReadTimeout)
	defer cancel()
	outcomes := make([]mailboxOutcome, len(r.mailboxes))
	var wg sync.WaitGroup
	for i, mailbox := range r.mailboxes {
		wg.Add(1)
		go func(i int, mailbox Mailbox) {
			defer wg.Done()
			wire, err := r.fetch(readCtx, mailbox, key)
			if err != nil {
				if errors.Is(err, errNoRecord) {
					outcomes[i] = outcomeMissing
				}
				return
			}
			rec, err := endpointrecord.Verify(wire, r.genesis, now)
			if err != nil || rec.ProviderPublicKey != key {
				return
			}
			if ValidEndpoint(rec.Endpoint, r.allowPrivate) != nil {
				// RR9c: the provider's own signed record, refused by the endpoint rule.
				outcomes[i] = outcomeRefused
				return
			}
			r.keep(account, rec, counter, wire)
			outcomes[i] = outcomeRecord
		}(i, mailbox)
	}
	wg.Wait()

	// RR9e: every read records every mailbox's outcome, whether or not a record is
	// held at the end, so a mailbox that only ever serves records is not "silent".
	r.noteOutcomes(outcomes, r.now())
	r.mu.Lock()
	held, have = r.cache[account]
	r.mu.Unlock()
	if have {
		return r.answer(account, held, now)
	}
	decidedAt := r.now()
	endpoint, source := r.verdict(outcomes, decidedAt)
	endpoint.answers = r.describe(outcomes, decidedAt)
	return endpoint, source
}

// describe says what each mailbox answered in one read, and when (RR12). It goes
// into the reason of a failed score, which the evidence hash covers.
func (r *RecordReader) describe(outcomes []mailboxOutcome, now time.Time) string {
	parts := make([]string, 0, len(outcomes))
	for i, outcome := range outcomes {
		answer := "no usable answer"
		switch outcome {
		case outcomeMissing:
			answer = "404"
		case outcomeRefused:
			answer = "refused record"
		case outcomeRecord:
			answer = "record"
		}
		parts = append(parts, r.mailboxes[i].String()+": "+answer)
	}
	return "at " + now.UTC().Format(time.RFC3339) + " " + strings.Join(parts, ", ")
}

// noteOutcomes records, per mailbox, the time of its last usable answer (RR9d, RR9e).
// A failed answer does not move that time.
func (r *RecordReader) noteOutcomes(outcomes []mailboxOutcome, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, outcome := range outcomes {
		if outcome == outcomeMissing || outcome == outcomeRefused || outcome == outcomeRecord {
			r.answeredAt[i] = now
		}
	}
}

// verdict decides, with no record held, what the reads say (RR9b, RR9c, RR9d).
// Each read's outcome is recorded per mailbox. A mailbox silent for MailboxSilentAfter
// is left out of the count, with an error log. Among the counted mailboxes:
//   - any failure in this read: SourceUnanswered (nothing is scored);
//   - otherwise a refused record of the provider's own: SourceRefused;
//   - otherwise SourceNone, which is "no record", only when every counted mailbox
//     answered 404 and they belong to at least minRecordMailboxes parties (HT2).
//   - Fewer than that many parties is SourceUnanswered, for "none" and
//     "refused" alike.
func (r *RecordReader) verdict(outcomes []mailboxOutcome, now time.Time) (AgentEndpoint, EndpointSource) {
	r.mu.Lock()
	var counted []int // the parties of the counted mailboxes
	missing := 0
	failed := false
	refused := false
	for i, outcome := range outcomes {
		last, ok := r.answeredAt[i]
		if !ok {
			last = r.since
		}
		if now.Sub(last) > MailboxSilentAfter {
			if at, logged := r.excludedLogged[i]; !logged || now.Sub(at) >= MailboxSilentAfter {
				r.excludedLogged[i] = now
				slog.Error("networkvalidator: mailbox left out of the endpoint-record count: no usable answer for over ten minutes",
					"mailbox", r.mailboxes[i].String(), "silent_since", last)
			}
			continue
		}
		counted = append(counted, r.parties[i])
		switch outcome {
		case outcomeMissing:
			missing++
		case outcomeRefused:
			refused = true
		case outcomeFailed:
			failed = true
		}
	}
	r.mu.Unlock()
	// RR9d: need = min(2, configured). Leaving a silent mailbox out may shrink the
	// count, never below need.
	// HT2: what counts is parties, not URLs. See sameParty.
	need := min(minRecordMailboxes, countParties(r.parties))
	if need < minRecordMailboxes && !r.singleMailboxVerdicts {
		// RR10b: one configured mailbox gives no "none" or refused verdict unless the
		// operator set VALIDATOR_SINGLE_MAILBOX_VERDICTS=true.
		need = minRecordMailboxes
	}
	switch {
	case len(counted) == 0 || failed || countParties(counted) < need:
		return AgentEndpoint{}, SourceUnanswered
	case refused:
		return AgentEndpoint{}, SourceRefused
	case missing == len(counted):
		return AgentEndpoint{}, SourceNone
	default:
		return AgentEndpoint{}, SourceUnanswered
	}
}

// answer turns a held record into the endpoint and its source. An expired record
// is returned with SourceExpired and kept.
func (r *RecordReader) answer(account [32]byte, held cachedRecord, now uint64) (AgentEndpoint, EndpointSource) {
	host, port, err := net.SplitHostPort(held.record.Endpoint)
	if err != nil {
		return AgentEndpoint{}, SourceNone
	}
	source := SourceRecord
	if now > held.record.SignedAt+endpointrecord.MaxLifetimeSecs {
		source = SourceExpired
	}
	portNumber, _ := strconv.ParseUint(port, 10, 16)
	return AgentEndpoint{
		AgentEndpoint:       "https://" + held.record.Endpoint,
		Host:                host,
		Port:                uint16(portNumber),
		PublicKey:           bytes.Clone(held.record.ProviderPublicKey[:]),
		DeclaredIngressMbps: mbps(held.record.IngressKbps),
		DeclaredEgressMbps:  mbps(held.record.EgressKbps),
		KeyPin:              held.record.KeyPin,
	}, source
}

// mbps converts a declared kbps figure to whole Mbps, clamped to the int32 the
// challenge code uses, so a huge signed value cannot wrap to a negative one (RR6).
func mbps(kbps uint64) int32 {
	v := kbps / 1000
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}

// keep stores rec if it is newer than the one held for the account, and marks the
// account's last successful read . Newest is the greatest by (counter, signed_at)
// : a record under an older counter never replaces one under a newer.
func (r *RecordReader) keep(account [32]byte, rec endpointrecord.Record, counter uint64, wire []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readAt[account] = r.now()
	if held, ok := r.cache[account]; ok {
		if held.counter > counter || (held.counter == counter && rec.SignedAt <= held.record.SignedAt) {
			return
		}
	}
	r.cache[account] = cachedRecord{record: rec, wire: append([]byte(nil), wire...), counter: counter}
}

// Get reads path, under the mailbox's base URL, with the mailbox's own transport
// rules: its authorities, no redirect, one deadline. At most limit bytes of the
// answer are read; a longer one is an error.
func (m Mailbox) Get(ctx context.Context, path string, query url.Values, limit int64) (int, []byte, error) {
	target := *m.base
	target.Path = trimSlash(target.Path) + path
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return 0, nil, err
	}
	response, err := m.http.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return 0, nil, err
	}
	if int64(len(body)) > limit {
		return 0, nil, fmt.Errorf("the mailbox answered more than %d bytes", limit)
	}
	return response.StatusCode, body, nil
}

// fetch GETs one record. A mailbox that has none, or fails, is an error here.
func (r *RecordReader) fetch(ctx context.Context, mailbox Mailbox, key [32]byte) ([]byte, error) {
	target := *mailbox.base
	target.Path = fmt.Sprintf("%s/endpoint-records/%s", trimSlash(target.Path), hex.EncodeToString(key[:]))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := mailbox.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxRecordBody))
		return nil, errNoRecord
	}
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

// HTTPClient is the client that talks to this mailbox: one that verifies an https mailbox against the certificates
// it was given (TrustCAs), and the default client for a plain http development mailbox.
func (m Mailbox) HTTPClient() *http.Client {
	if m.http == nil {
		return &http.Client{Timeout: 15 * time.Second}
	}
	return m.http
}
