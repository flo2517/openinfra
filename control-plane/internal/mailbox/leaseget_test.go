package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// gatewayCaller is a registered gateway with its transport key.
type gatewayCaller struct {
	account [32]byte
	priv    ed25519.PrivateKey
}

func newGatewayCaller(t *testing.T, rig *leaseRecordRig) gatewayCaller {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	g := gatewayCaller{account: [32]byte{0x6A, 0x01}, priv: priv}
	var key [32]byte
	copy(key[:], pub)
	rig.head.gateways[g.account] = key
	return g
}

func (g gatewayCaller) request(rig *leaseRecordRig, lease, block uint64, mailboxID string, tlsOn bool) *http.Request {
	msg := gateway.LeaseGetMessage(rig.genesis, mailboxID, lease, g.account, block)
	sig := ed25519.Sign(g.priv, msg)
	target := "http://mailbox.test/lease-endpoint-records/" + strconv.FormatUint(lease, 10)
	if tlsOn {
		target = "https://mailbox.test/lease-endpoint-records/" + strconv.FormatUint(lease, 10)
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("X-Openinfra-Gateway", hex.EncodeToString(g.account[:]))
	req.Header.Set("X-Openinfra-Block", strconv.FormatUint(block, 10))
	req.Header.Set("X-Openinfra-Signature", hex.EncodeToString(sig))
	if tlsOn {
		req.TLS = &tls.ConnectionState{}
	}
	return req
}

func serve(rig *leaseRecordRig, req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	rig.server.Handler().ServeHTTP(rr, req)
	return rr
}

const testMailbox = "https://mailbox.test"

func readyRig(t *testing.T) (*leaseRecordRig, gatewayCaller) {
	t.Helper()
	rig := newLeaseRecordRig(t, 8, 8)
	if err := rig.store.SetLeaseMailboxID(testMailbox, true); err != nil {
		t.Fatal(err)
	}
	g := newGatewayCaller(t, rig)
	if rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now(), rig.signer)); rr.Code != http.StatusNoContent {
		t.Fatalf("seed PUT %d", rr.Code)
	}
	return rig, g
}

func TestADecodedGatewayRecordGivesItsTransportKey(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	endpoint := []byte("abc")
	value := append([]byte{byte(len(endpoint) << 2)}, endpoint...)
	value = append(value, key[:]...)
	value = binary.LittleEndian.AppendUint64(value, 1000) // the bond (u64)
	got, err := decodeGatewayTransportKey(value)
	if err != nil || got != key {
		t.Fatalf("decoded %x, %v; want %x", got, err, key)
	}
	if _, err := decodeGatewayTransportKey(value[:len(value)-1]); err == nil {
		t.Fatal("a short record decoded")
	}
}

func TestARegisteredGatewayReadsTheHeldRecord(t *testing.T) {
	rig, g := readyRig(t)
	wire, _ := rig.store.get(7)
	rr := serve(rig, g.request(rig, 7, rig.head.finalized, testMailbox, true))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	if !bytes.Equal(rr.Body.Bytes(), wire) {
		t.Fatal("the body is not the held record")
	}
}

// Every refusal gets the same status and body, so nothing leaks.
func TestEveryRefusalAnswersTheSameWay(t *testing.T) {
	cases := map[string]func(rig *leaseRecordRig, g gatewayCaller) *http.Request{
		"unregistered gateway": func(rig *leaseRecordRig, g gatewayCaller) *http.Request {
			delete(rig.head.gateways, g.account)
			return g.request(rig, 7, rig.head.finalized, testMailbox, true)
		},
		"signed for another mailbox": func(rig *leaseRecordRig, g gatewayCaller) *http.Request {
			return g.request(rig, 7, rig.head.finalized, "https://other.test", true)
		},
		"block too old": func(rig *leaseRecordRig, g gatewayCaller) *http.Request {
			return g.request(rig, 7, rig.head.finalized-100, testMailbox, true)
		},
		"unknown lease": func(rig *leaseRecordRig, g gatewayCaller) *http.Request {
			rig.head.exists = false
			return g.request(rig, 7, rig.head.finalized, testMailbox, true)
		},
		"lease not live": func(rig *leaseRecordRig, g gatewayCaller) *http.Request {
			rig.head.facts.State = LeaseStateCompleted
			return g.request(rig, 7, rig.head.finalized, testMailbox, true)
		},
		"no record held": func(rig *leaseRecordRig, g gatewayCaller) *http.Request {
			return g.request(rig, 8, rig.head.finalized, testMailbox, true)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			rig, g := readyRig(t)
			rr := serve(rig, build(rig, g))
			if rr.Code != http.StatusNotFound {
				t.Fatalf("status %d, want 404", rr.Code)
			}
			if strings.TrimSpace(rr.Body.String()) != leaseNotFoundBody {
				t.Fatalf("body %q", rr.Body.String())
			}
		})
	}
}

func TestAForgedSignatureIsRefused(t *testing.T) {
	rig, g := readyRig(t)
	req := g.request(rig, 7, rig.head.finalized, testMailbox, true)
	sig := req.Header.Get("X-Openinfra-Signature")
	b, _ := hex.DecodeString(sig)
	b[0] ^= 0xFF
	req.Header.Set("X-Openinfra-Signature", hex.EncodeToString(b))
	if rr := serve(rig, req); rr.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", rr.Code)
	}
}

func TestPlainHTTPIsRefusedForASignedRead(t *testing.T) {
	rig, g := readyRig(t)
	rr := serve(rig, g.request(rig, 7, rig.head.finalized, testMailbox, false))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rr.Code)
	}
}

func TestAChainFailureAnswers503(t *testing.T) {
	rig, g := readyRig(t)
	rig.head.err = ErrChainUnavailable
	if rr := serve(rig, g.request(rig, 7, rig.head.finalized, testMailbox, true)); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rr.Code)
	}
}

func TestTheReadBudgetIsPerSource(t *testing.T) {
	rig, g := readyRig(t)
	for i := 0; i < maxLeaseGetsPerSourcePerMinute; i++ {
		serve(rig, g.request(rig, 7, rig.head.finalized, testMailbox, true))
	}
	if rr := serve(rig, g.request(rig, 7, rig.head.finalized, testMailbox, true)); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("read over the budget: status %d, want 429", rr.Code)
	}
}

func TestThePutBudgetIsPerSource(t *testing.T) {
	rig := newLeaseRecordRig(t, 64, 64)
	for i := 0; i < maxLeasePutsPerSourcePerMinute; i++ {
		rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now()-uint64(i), rig.signer))
	}
	if rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now(), rig.signer)); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("PUT over the budget: status %d, want 429", rr.Code)
	}
}

func TestRepeatedBadSignaturesCloseTheSource(t *testing.T) {
	rig, g := readyRig(t)
	for i := 0; i < maxBadSignaturesPerMinute; i++ {
		req := g.request(rig, 7, rig.head.finalized, "https://other.test", true)
		serve(rig, req)
	}
	if rr := serve(rig, g.request(rig, 7, rig.head.finalized, testMailbox, true)); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d refused signatures: status %d, want 429", maxBadSignaturesPerMinute, rr.Code)
	}
}

// GT2b: one gateway account behind many sources is still budgeted.
func TestOneGatewayAccountIsBudgetedAcrossSources(t *testing.T) {
	rig, g := readyRig(t)
	for i := 0; i < maxLeaseGetsPerSourcePerMinute; i++ {
		req := g.request(rig, 7, rig.head.finalized, testMailbox, true)
		req.RemoteAddr = "[2001:db8:" + strconv.Itoa(i) + "::1]:1000"
		serve(rig, req)
	}
	req := g.request(rig, 7, rig.head.finalized, testMailbox, true)
	req.RemoteAddr = "[2001:db9::1]:1000"
	if rr := serve(rig, req); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429 for the account over its budget", rr.Code)
	}
}

// GT1b: plain http is served only in dev, and only to a loopback host.
func TestPlainHTTPIsServedOnlyToLoopbackInDev(t *testing.T) {
	rig, g := readyRig(t)
	rig.store.SetLeaseMailboxID(testMailbox, false)
	req := g.request(rig, 7, rig.head.finalized, testMailbox, false)
	if rr := serve(rig, req); rr.Code != http.StatusForbidden {
		t.Fatalf("plain http to a public name: status %d, want 403", rr.Code)
	}
	// GT1c: the connection decides, not the Host header.
	req = g.request(rig, 7, rig.head.finalized, testMailbox, false)
	req.RemoteAddr = "192.0.2.9:1000"
	req.Host = "127.0.0.1:8080"
	if rr := serve(rig, req); rr.Code != http.StatusForbidden {
		t.Fatalf("plain http from a public address with a loopback Host: status %d, want 403", rr.Code)
	}
	req = g.request(rig, 7, rig.head.finalized, testMailbox, false)
	req.RemoteAddr = "127.0.0.1:1000"
	if rr := serve(rig, req); rr.Code != http.StatusOK {
		t.Fatalf("plain http from a loopback connection in dev: status %d, want 200", rr.Code)
	}
}

// GT3: the identifier is normalised and bounded at set-up.
func TestTheMailboxIdentifierIsNormalisedAndBounded(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	if err := rig.store.SetLeaseMailboxID("HTTPS://Mailbox.Test/", true); err != nil {
		t.Fatal(err)
	}
	if rig.store.reads.mailboxID != "https://mailbox.test" {
		t.Fatalf("identifier %q", rig.store.reads.mailboxID)
	}
	if err := rig.store.SetLeaseMailboxID(strings.Repeat("a", 70000), true); err == nil {
		t.Fatal("an identifier over 65,535 bytes was accepted")
	}
}

// GT4: a full table refuses a new source and keeps the others' counts.
func TestAFullLimiterRefusesNewSourcesAndKeepsTheOthers(t *testing.T) {
	l := newSourceLimiter(1)
	now := time.Now()
	if !l.allow("a", now) {
		t.Fatal("the first request is refused")
	}
	for i := 0; i < maxLeaseSourcesTracked; i++ {
		l.stamps[strconv.Itoa(i)] = []time.Time{now}
	}
	if l.allow("new", now) {
		t.Fatal("a new source is admitted into a full table")
	}
	if l.allow("a", now) {
		t.Fatal("source a's count was forgotten")
	}
}

// GT5: entries expire, so a full table does not refuse every newcomer for ever.
func TestExpiredSourcesMakeRoomForNewcomers(t *testing.T) {
	l := newSourceLimiter(1)
	past := time.Now().Add(-2 * time.Minute)
	for i := 0; i < maxLeaseSourcesTracked; i++ {
		l.stamps[strconv.Itoa(i)] = []time.Time{past}
	}
	if !l.allow("new", time.Now()) {
		t.Fatal("a newcomer is refused although every entry has expired")
	}
	if len(l.stamps) != 1 {
		t.Fatalf("%d entries kept, want 1", len(l.stamps))
	}
}

// LM4: outside the dev flag the identifier must be an https URL.
func TestTheMailboxIdentifierIsHTTPSOutsideTheDevFlag(t *testing.T) {
	s := &LeaseEndpointStore{}
	s.reads.requireTLS = true
	if err := s.SetLeaseMailboxID("http://mail.example", true); err == nil {
		t.Fatal("a plain http identifier was accepted outside the dev flag")
	}
	if err := s.SetLeaseMailboxID("HTTPS://Mail.Example/", true); err != nil {
		t.Fatalf("an https identifier was refused: %v", err)
	}
	if err := s.SetLeaseMailboxID("http://127.0.0.1:8080", false); err != nil {
		t.Fatalf("the dev flag refused plain http: %v", err)
	}
}
