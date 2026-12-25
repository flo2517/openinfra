package networkvalidator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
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
		m, err := ParseMailbox(raw, true)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, m)
	}
	r := NewRecordReader(parsed, rrGenesis, false)
	r.singleMailboxVerdicts = true // tests that use one mailbox set the RR10b switch
	r.now = func() time.Time { return time.Unix(int64(now), 0) }
	return r
}

func TestAValidRecordGivesTheEndpointAndItsDeclaredBandwidth(t *testing.T) {
	signer := rrKey(1)
	account := accountOf(signer)
	var gets atomic.Int32
	box := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-10, "203.0.113.7:7443"), &gets)
	ep, src := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), account, true)
	if src != SourceRecord || ep.AgentEndpoint != "https://203.0.113.7:7443" || ep.Host != "203.0.113.7" || ep.Port != 7443 {
		t.Fatalf("want the record's endpoint, got %+v src=%v", ep, src)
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
	// A record that does not verify is an answer that is not usable, not "no record" (RR9b).
	if _, src := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), accountOf(victim), true); src != SourceUnanswered {
		t.Fatalf("a record signed by another key must not resolve the victim: source=%v", src)
	}
}

// ADR-049 Amendment 6: after a rotation the record is read and checked under
// the key the provider signs with now, and the old key's record is dropped.
func TestARotatedProviderIsReadUnderItsPresentKey(t *testing.T) {
	old, present := rrKey(5), rrKey(6)
	account := accountOf(old)
	var gets atomic.Int32
	oldBox := fakeMailbox(t, account, rrRecord(old, rrGenesis, rrNow-20, "203.0.113.7:7443"), &gets)
	newBox := fakeMailbox(t, accountOf(present), rrRecord(present, rrGenesis, rrNow-30, "203.0.113.9:7443"), &gets)
	reader := readerAt(t, rrNow, oldBox.URL, newBox.URL)

	ep, src := reader.Endpoint(context.Background(), account, true)
	if src != SourceRecord || ep.Host != "203.0.113.7" {
		t.Fatalf("before the rotation the account's record is used, got %+v src=%v", ep, src)
	}
	reader.SetSigningKeys(blockchainbridge.LiveList{Head: 2, Live: map[[32]byte]blockchainbridge.LiveProvider{account: {Key: accountOf(present)}}})
	ep, src = reader.Endpoint(context.Background(), account, true)
	if src != SourceRecord || ep.Host != "203.0.113.9" {
		t.Fatalf("after the rotation the present key's record is used, got %+v src=%v", ep, src)
	}
	want := accountOf(present)
	if !bytes.Equal(ep.PublicKey, want[:]) {
		t.Fatal("answers must be checked against the present key")
	}
}

func TestAProviderTheChainDoesNotListIsNotLookedUp(t *testing.T) {
	signer := rrKey(4)
	var gets atomic.Int32
	box := fakeMailbox(t, accountOf(signer), rrRecord(signer, rrGenesis, rrNow-10, "203.0.113.8:7443"), &gets)
	if _, src := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), accountOf(signer), false); src != SourceNotLive {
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
	// The mailbox answered, but with a record that does not verify: that is not
	// "no record" (RR9b), so the source is SourceUnanswered, never SourceNone.
	if _, src := readerAt(t, rrNow, box.URL).Endpoint(context.Background(), accountOf(signer), true); src != SourceUnanswered {
		t.Fatalf("a record from another chain must not resolve: source=%v", src)
	}
}

func TestTheNewestRecordAcrossMailboxesWins(t *testing.T) {
	signer := rrKey(6)
	account := accountOf(signer)
	var gets1, gets2 atomic.Int32
	old := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-100, "203.0.113.11:7443"), &gets1)
	newer := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-5, "203.0.113.12:7443"), &gets2)
	ep, src := readerAt(t, rrNow, old.URL, newer.URL).Endpoint(context.Background(), account, true)
	if src != SourceRecord || ep.Host != "203.0.113.12" {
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
	if _, src := reader.Endpoint(context.Background(), account, true); src != SourceRecord {
		t.Fatal("the first read must find the record")
	}
	box.Close()
	// A forced read during the outage fails, and the held record is still the answer.
	if ep, src := reader.Refresh(context.Background(), account, true); src != SourceRecord || ep.Host != "203.0.113.13" {
		t.Fatalf("the held record must survive an outage, got src=%v", src)
	}
	// RR2: past its expiry the record is still returned, marked expired, and kept.
	reader.now = func() time.Time { return time.Unix(int64(rrNow-10+endpointrecord.MaxLifetimeSecs+1), 0) }
	ep, src := reader.Refresh(context.Background(), account, true)
	if src != SourceExpired || ep.Host != "203.0.113.13" {
		t.Fatalf("an expired record must still answer, marked expired; got src=%v ep=%+v", src, ep)
	}
	if _, held := reader.cache[account]; !held {
		t.Fatal("an expired record must be kept, not deleted")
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

// RR9f: https is accepted; http only with the dev switch; userinfo refused whatever
// the scheme, and the error never shows the credentials.
func TestAMailboxIsHTTPSUnlessTheDevSwitchIsSet(t *testing.T) {
	if _, err := ParseMailbox("https://mail.example/prefix", false); err != nil {
		t.Fatalf("an https URL must parse, got %v", err)
	}
	if _, err := ParseMailbox("http://mail.example/prefix", false); err == nil {
		t.Fatal("http must be refused without VALIDATOR_ALLOW_HTTP_MAILBOXES")
	}
	if _, err := ParseMailbox("http://mail.example/prefix", true); err != nil {
		t.Fatalf("http with the dev switch must parse, got %v", err)
	}
	if _, err := ParseMailbox("ftp://mail.example", true); err == nil {
		t.Fatal("a non-http scheme must be refused")
	}
}

func TestAMailboxWithCredentialsIsRefusedWithoutPrintingThem(t *testing.T) {
	for _, raw := range []string{"https://user:secret@mail.example", "http://user:secret@mail.example",
		"ftp://user:secret@mail.example", "https://user:secret@mail.example:port", "https://user:sec ret@mail.example",
		"user:secret@mail.example", "https:user:secret@mail.example", "https:/user:secret@mail.example",
		"https://secret@mail.example", "https://mail.example/?token=secret", "https://mail.example/#secret"} {
		_, err := ParseMailbox(raw, true)
		if err == nil {
			t.Fatalf("%s must be refused", raw)
		}
		if strings.Contains(err.Error(), "sec") {
			t.Fatalf("the error must not show the password: %v", err)
		}
	}
}

// signing keys from a list at an older head than the one held are not taken.
func TestASigningKeyListFromAnOlderHeadIsNotTaken(t *testing.T) {
	reader := &RecordReader{}
	var account, newKey, oldKey [32]byte
	account[0], newKey[0], oldKey[0] = 1, 2, 3
	reader.SetSigningKeys(blockchainbridge.LiveList{Head: 7, Live: map[[32]byte]blockchainbridge.LiveProvider{account: {Key: newKey, Rotations: 1}}})
	reader.SetSigningKeys(blockchainbridge.LiveList{Head: 6, Live: map[[32]byte]blockchainbridge.LiveProvider{account: {Key: oldKey, Rotations: 0}}})
	if reader.keys[account] != newKey || reader.counters[account] != 1 {
		t.Fatalf("the list at head 7 must stay, got key first byte %d counter %d", reader.keys[account][0], reader.counters[account])
	}
}
