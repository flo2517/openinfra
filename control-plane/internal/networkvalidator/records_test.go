package networkvalidator

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/endpointrecord"
)

var rrGenesis = [32]byte{0x47}

const rrNow uint64 = 1_800_000_000

func rrKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(append([]byte{seed}, make([]byte, 31)...))
}

// rrRecord builds a wire record signed by signer for the key of signer.
func rrRecord(signer ed25519.PrivateKey, genesis [32]byte, signedAt uint64, endpoint string) []byte {
	pub := signer.Public().(ed25519.PublicKey)
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, genesis[:]...)
	body = append(body, pub...)
	body = binary.BigEndian.AppendUint64(body, signedAt)
	body = binary.BigEndian.AppendUint32(body, uint32(len(endpoint)))
	body = append(body, endpoint...)
	body = binary.BigEndian.AppendUint64(body, 2000) // ingress kbps
	body = binary.BigEndian.AppendUint64(body, 1000) // egress kbps
	body = append(body, make([]byte, 32)...)
	msg := append([]byte(endpointrecord.RecordDomain), body...)
	return append(body, ed25519.Sign(signer, msg)...)
}

func accountOf(signer ed25519.PrivateKey) [32]byte {
	var a [32]byte
	copy(a[:], signer.Public().(ed25519.PublicKey))
	return a
}

// fakeMailbox serves the given record for account (or 404 when nil), and counts GETs.
func fakeMailbox(t *testing.T, account [32]byte, wire []byte, gets *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		if wire == nil || r.URL.Path != "/endpoint-records/"+hex.EncodeToString(account[:]) {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(wire)
	}))
	t.Cleanup(server.Close)
	return server
}

func readerAt(t *testing.T, now uint64, boxes ...string) *RecordReader {
	t.Helper()
	var parsed []Mailbox
	for _, raw := range boxes {
		m, err := ParseMailbox(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, m)
	}
	r := NewRecordReader(parsed, rrGenesis, false)
	r.now = func() time.Time { return time.Unix(int64(now), 0) }
	return r
}

func TestAValidRecordGivesTheEndpointAndItsDeclaredBandwidth(t *testing.T) {
	signer := rrKey(1)
	account := accountOf(signer)
	var gets atomic.Int32
	box := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-10, "203.0.113.7:7443"), &gets)
	ep, ok := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), account, true)
	if !ok || ep.AgentEndpoint != "203.0.113.7:7443" {
		t.Fatalf("want the record's endpoint, got %+v ok=%v", ep, ok)
	}
	if ep.DeclaredIngressMbps != 2 || ep.DeclaredEgressMbps != 1 {
		t.Fatalf("declared bandwidth must be Mbps from the kbps fields, got %d/%d", ep.DeclaredIngressMbps, ep.DeclaredEgressMbps)
	}
}

// A record filed under one provider's path but signed by another key is refused.
func TestARecordSignedByAnotherKeyIsRefused(t *testing.T) {
	victim := rrKey(2)
	attacker := rrKey(3)
	var gets atomic.Int32
	box := fakeMailbox(t, accountOf(victim), rrRecord(attacker, rrGenesis, rrNow-10, "198.51.100.9:7443"), &gets)
	if _, ok := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), accountOf(victim), true); ok {
		t.Fatal("a record signed by another key must not resolve the victim")
	}
}

func TestAProviderTheChainDoesNotListIsNotLookedUp(t *testing.T) {
	signer := rrKey(4)
	var gets atomic.Int32
	box := fakeMailbox(t, accountOf(signer), rrRecord(signer, rrGenesis, rrNow-10, "203.0.113.8:7443"), &gets)
	if _, ok := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), accountOf(signer), false); ok {
		t.Fatal("an unregistered provider must not resolve")
	}
	if gets.Load() != 0 {
		t.Fatalf("no mailbox should be asked for an unregistered provider, got %d", gets.Load())
	}
}

func TestTheWrongChainIsRefused(t *testing.T) {
	signer := rrKey(5)
	var gets atomic.Int32
	box := fakeMailbox(t, accountOf(signer), rrRecord(signer, [32]byte{0x99}, rrNow-10, "203.0.113.10:7443"), &gets)
	if _, ok := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), accountOf(signer), true); ok {
		t.Fatal("a record from another chain must not resolve")
	}
}

func TestTheNewestRecordAcrossMailboxesWins(t *testing.T) {
	signer := rrKey(6)
	account := accountOf(signer)
	var gets1, gets2 atomic.Int32
	old := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-100, "203.0.113.11:7443"), &gets1)
	newer := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-5, "203.0.113.12:7443"), &gets2)
	ep, ok := readerAt(t, rrNow, old.URL, newer.URL).Endpoint(context.Background(), account, true)
	if !ok || ep.AgentEndpoint != "203.0.113.12:7443" {
		t.Fatalf("the newer signed_at must win, got %+v", ep)
	}
}

// A mailbox outage keeps the last valid record, until that record expires.
func TestTheLastValidRecordIsKeptThroughAnOutageAndExpires(t *testing.T) {
	signer := rrKey(7)
	account := accountOf(signer)
	var gets atomic.Int32
	box := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-10, "203.0.113.13:7443"), &gets)
	reader := readerAt(t, rrNow, box.URL)
	if _, ok := reader.Endpoint(context.Background(), account, true); !ok {
		t.Fatal("the first read must find the record")
	}
	box.Close()
	if ep, ok := reader.Endpoint(context.Background(), account, true); !ok || ep.AgentEndpoint != "203.0.113.13:7443" {
		t.Fatalf("the held record must survive an outage, got ok=%v", ok)
	}
	reader.now = func() time.Time { return time.Unix(int64(rrNow-10+endpointrecord.MaxLifetimeSecs+1), 0) }
	if _, ok := reader.Endpoint(context.Background(), account, true); ok {
		t.Fatal("an expired record must not resolve; the caller falls back to the dashboard")
	}
}

func TestTheEndpointGrammarRefusesMalformedAndPrivateAddresses(t *testing.T) {
	cases := map[string]bool{ // endpoint -> ok with allowPrivate=false
		"203.0.113.7:7443":  true,
		"mail.example:7443": true,
		"203.0.113.7":       false,
		"203.0.113.7:0":     false,
		"203.0.113.7:70000": false,
		":7443":             false,
		"10.0.0.5:7443":     false,
		"127.0.0.1:7443":    false,
		"[::1]:7443":        false,
		"169.254.1.1:7443":  false,
	}
	for endpoint, want := range cases {
		err := ValidEndpoint(endpoint, false)
		if (err == nil) != want {
			t.Errorf("ValidEndpoint(%q, false): want ok=%v, got %v", endpoint, want, err)
		}
	}
	if err := ValidEndpoint("10.0.0.5:7443", true); err != nil {
		t.Fatalf("the dev option must allow a private address, got %v", err)
	}
}

func TestAMailboxMustBeHTTP(t *testing.T) {
	if _, err := ParseMailbox("https://mail.example"); err == nil {
		t.Fatal("https must be refused")
	}
	if _, err := ParseMailbox("http://mail.example/prefix"); err != nil {
		t.Fatalf("an http URL with a prefix must parse, got %v", err)
	}
}
