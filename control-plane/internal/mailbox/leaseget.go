package mailbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
)

// ADR-069 Amendment 3, "Who may read a record" (the signed read, accepted by the
// coordinator with GT1 and GT2). A registered gateway reads a lease's record:
//
//	GET /lease-endpoint-records/{lease_id}
//	X-Openinfra-Gateway:   the gateway's account, 64 hex characters
//	X-Openinfra-Block:     a finalized block number, decimal
//	X-Openinfra-Signature: 128 hex characters, Ed25519 over the message below
//
// The message is the domain, the genesis, the mailbox identifier (u16 length, then
// ASCII), the lease id (u64 LE), the gateway account and the block (u64 LE). The
// key is the gateway's transport key from Gateway::Gateways at the finalized head.
//
// Every refusal (unregistered gateway, bad signature, block outside the window,
// unknown or not live lease, no record) answers 404 with the same body, so nothing
// leaks. Only a chain read that fails answers 503, and an over-budget source 429.
// The request must arrive over https (GT1).

const (
	// leaseGetBlockWindow is how far the request's block may differ from the mailbox's
	// finalized head, either way.
	leaseGetBlockWindow = 16
	// LM1: per-source budgets, counted before any chain read.
	maxLeasePutsPerSourcePerMinute = 30
	maxLeaseGetsPerSourcePerMinute = 120
	maxLeaseSourcesTracked         = 10000
	leaseNotFoundBody              = "no record"
)

var _ GatewayHead = (*rpcHead)(nil)

// GatewayHead is the registry read a finalized head offers (Gateway::Gateways).
type GatewayHead interface {
	GatewayTransportKey(ctx context.Context, account [32]byte) (key [32]byte, found bool, err error)
}

// sourceLimiter is a per-source budget over one minute.
type sourceLimiter struct {
	mu     sync.Mutex
	max    int
	stamps map[string][]time.Time
}

func newSourceLimiter(max int) *sourceLimiter {
	return &sourceLimiter{max: max, stamps: map[string][]time.Time{}}
}

// allow records one request from src and reports whether it is within budget.
func (l *sourceLimiter) allow(src string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	recent := l.stamps[src][:0]
	for _, at := range l.stamps[src] {
		if now.Sub(at) < time.Minute {
			recent = append(recent, at)
		}
	}
	if len(recent) >= l.max {
		l.stamps[src] = recent
		return false
	}
	// GT5: entries expire. A full table first drops every source with no stamp in the
	// last minute; a newcomer is refused only if the table is still full (GT4), so no
	// source's live count is forgotten.
	if _, ok := l.stamps[src]; !ok && len(l.stamps) >= maxLeaseSourcesTracked {
		for k, stamps := range l.stamps {
			live := false
			for _, at := range stamps {
				if now.Sub(at) < time.Minute {
					live = true
					break
				}
			}
			if !live {
				delete(l.stamps, k)
			}
		}
		if len(l.stamps) >= maxLeaseSourcesTracked {
			return false
		}
	}
	l.stamps[src] = append(recent, now)
	return true
}

// leaseReadState is the signed read's state, held by the store.
type leaseReadState struct {
	mailboxID  string
	requireTLS bool
	puts       *sourceLimiter
	gets       *sourceLimiter
	accounts   *sourceLimiter // GT2b: per gateway account, counted after the signature
	badSigs    *badSignatures
}

// SetLeaseMailboxID sets the identifier this mailbox signs into a read: the public
// base URL the operator configures. The form is normal (no final slash, lower-case
// scheme and host), and at most 65,535 bytes, the u16 length of the message. Empty
// refuses reads. requireTLS false (dev only) still refuses a plain-http request that
// does not name a loopback host.
func (s *LeaseEndpointStore) SetLeaseMailboxID(id string, requireTLS bool) error {
	id = strings.TrimSuffix(strings.ToLower(id), "/")
	if len(id) > math.MaxUint16 {
		return errors.New("mailbox: the mailbox identifier is longer than 65,535 bytes")
	}
	// LM4: outside the dev flag the identifier is the https URL gateways sign.
	if requireTLS && !strings.HasPrefix(id, "https://") {
		return errors.New("mailbox: the mailbox identifier must begin with https:// (plain http needs the dev flag)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads.mailboxID = id
	s.reads.requireTLS = requireTLS
	return nil
}

// decodeGatewayTransportKey reads Gateway::Gateways' value: the endpoint (a SCALE
// compact-length byte string), the 32-byte transport key, the u64 bond. Anything else
// is refused.
func decodeGatewayTransportKey(value []byte) ([32]byte, error) {
	var key [32]byte
	if len(value) == 0 {
		return key, errors.New("empty gateway record")
	}
	var n, at int
	switch value[0] & 3 {
	case 0:
		n, at = int(value[0]>>2), 1
	case 1:
		if len(value) < 2 {
			return key, errors.New("short compact length")
		}
		n, at = int(binary.LittleEndian.Uint16(value[:2])>>2), 2
	case 2:
		if len(value) < 4 {
			return key, errors.New("short compact length")
		}
		n, at = int(binary.LittleEndian.Uint32(value[:4])>>2), 4
	default:
		return key, errors.New("big-integer compact length is not an endpoint")
	}
	if len(value) != at+n+32+8 {
		return key, fmt.Errorf("gateway record of %d bytes does not match its endpoint length %d", len(value), n)
	}
	copy(key[:], value[at+n:at+n+32])
	return key, nil
}

// GatewayTransportKey reads Gateway::Gateways[account] at this head.
func (h *rpcHead) GatewayTransportKey(ctx context.Context, account [32]byte) ([32]byte, bool, error) {
	value, found, err := h.storage(ctx, blockchainbridge.GatewayRecordStorageKey(account[:]))
	if err != nil || !found {
		return [32]byte{}, false, err
	}
	key, err := decodeGatewayTransportKey(value)
	if err != nil {
		return [32]byte{}, false, fmt.Errorf("%w: %v", ErrChainUnavailable, err)
	}
	return key, true, nil
}

// parseGetHeaders reads the three headers; any failure is a refusal, not an error.
func parseGetHeaders(r *http.Request) (account [32]byte, block uint64, sig []byte, ok bool) {
	a, err := hex.DecodeString(r.Header.Get("X-Openinfra-Gateway"))
	if err != nil || len(a) != 32 {
		return account, 0, nil, false
	}
	copy(account[:], a)
	block, err = strconv.ParseUint(r.Header.Get("X-Openinfra-Block"), 10, 64)
	if err != nil {
		return account, 0, nil, false
	}
	sig, err = hex.DecodeString(r.Header.Get("X-Openinfra-Signature"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return account, 0, nil, false
	}
	return account, block, sig, true
}

// refuseRead answers the one 404 for every refusal and logs why (GT3). The answer
// itself is never logged.
func (s *Server) refuseRead(w http.ResponseWriter, lease uint64, reason string) {
	s.log.Info("signed lease read refused", "lease_id", lease, "reason", reason)
	writeError(w, http.StatusNotFound, leaseNotFoundBody)
}

// getLeaseEndpointRecord serves a lease's record to a registered gateway (Amendment 3).
func (s *Server) getLeaseEndpointRecord(w http.ResponseWriter, r *http.Request, leaseID uint64) {
	st := s.leaseRecords
	now := st.clock()
	if !st.reads.gets.allow(sourceOf(r), now) {
		writeError(w, http.StatusTooManyRequests, "too many reads from this source")
		return
	}
	if r.TLS == nil && !(!st.reads.requireTLS && loopbackConn(r.RemoteAddr)) {
		writeError(w, http.StatusForbidden, "https is required for a signed read")
		return
	}
	if st.reads.mailboxID == "" {
		s.refuseRead(w, leaseID, "no mailbox identifier is set")
		return
	}
	if st.reads.badSigs.over(r) {
		writeError(w, http.StatusTooManyRequests, "too many refused signatures from this source")
		return
	}
	account, block, sig, ok := parseGetHeaders(r)
	if !ok {
		s.refuseRead(w, leaseID, "the headers are malformed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	head, err := s.leaseMesh.AtHead(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	finalized := head.FinalizedBlock()
	if block > finalized+leaseGetBlockWindow || finalized > block+leaseGetBlockWindow {
		s.refuseRead(w, leaseID, "the block is outside the window")
		return
	}
	gh, ok := head.(GatewayHead)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	transport, registered, err := gh.GatewayTransportKey(ctx, account)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	msg := gateway.LeaseGetMessage(st.genesis, st.reads.mailboxID, leaseID, account, block)
	if !registered || !ed25519.Verify(transport[:], msg, sig) {
		st.reads.badSigs.add(r)
		s.refuseRead(w, leaseID, "the gateway is unregistered or the signature is bad")
		return
	}
	if !st.reads.accounts.allow(hex.EncodeToString(account[:]), now) {
		writeError(w, http.StatusTooManyRequests, "too many reads for this gateway")
		return
	}
	facts, exists, err := head.Lease(ctx, leaseID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !exists || facts.State != LeaseStateActive || finalized >= uint64(facts.End) {
		s.refuseRead(w, leaseID, "the lease is unknown or not live")
		return
	}
	wire, held := st.get(leaseID)
	if !held {
		s.refuseRead(w, leaseID, "no record is held")
		return
	}
	presentKey, err := head.PresentKey(ctx, facts.Provider)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if _, err := gateway.VerifyLeaseRecord(wire, st.genesis, facts.Provider, leaseID, ed25519.PublicKey(presentKey[:]), now); err != nil {
		s.refuseRead(w, leaseID, "the record does not verify under the present key")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bytes.Clone(wire))
}

// loopbackConn reports whether the connection itself comes from the loopback interface
// (GT1c: the Host header is the client's choice, the remote address is not). Dev only.
func loopbackConn(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
