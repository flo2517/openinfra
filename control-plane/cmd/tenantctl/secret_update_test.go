package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/secretupdate"
)

type suFixture struct {
	genesis     [32]byte
	providerPub *hybridkem.PublicKey
	providerKey *hybridkem.PrivateKey
	consumerPub ed25519.PublicKey
	consumer    ed25519.PrivateKey
	tsi         *compositesig.PrivateKey
}

func newSUFixture(t *testing.T) suFixture {
	t.Helper()
	pub, priv, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cpub, cpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	tsi, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	var genesis [32]byte
	genesis[0] = 0x5A
	return suFixture{genesis: genesis, providerPub: pub, providerKey: priv, consumerPub: cpub, consumer: cpriv, tsi: tsi}
}

// The sealed value opens only with the provider's key and the update's own
// info; both signatures verify over the exact fields that were sent.
func TestBuildSecretUpdateSealsAndSignsWhatTheMailboxAndAgentCheck(t *testing.T) {
	f := newSUFixture(t)
	value := []byte("the-new-password")
	req, err := buildSecretUpdate(f.genesis, 7, "db-password", 3, 1000, value, f.providerPub, f.consumer, f.tsi)
	if err != nil {
		t.Fatal(err)
	}
	info := secretupdate.Info(f.genesis, 7, req.SecretID, 3)
	plain, err := hybridkem.Open(f.providerKey, info, req.Envelope)
	if err != nil || !bytes.Equal(plain, value) {
		t.Fatalf("the provider cannot open the value: %v", err)
	}
	if bytes.Contains(req.Envelope, value) {
		t.Fatal("the value appears in clear in the envelope")
	}
	var consumerAcct [32]byte
	copy(consumerAcct[:], f.consumerPub)
	if !secretupdate.VerifyConsumer(f.genesis, 7, req.SecretID, 3, 1000, req.Envelope, req.TSISig, consumerAcct, req.ConsumerSig) {
		t.Fatal("the mailbox would refuse the consumer signature")
	}
	if err := secretupdate.Verify(f.tsi.PublicKey(), f.genesis, 7, req.SecretID, 3, 1000, req.Envelope, req.TSISig); err != nil {
		t.Fatalf("the Agent would refuse the TSI signature: %v", err)
	}
}

func TestBuildSecretUpdateRefusesEmptyAndOversizeValues(t *testing.T) {
	f := newSUFixture(t)
	for name, v := range map[string][]byte{"empty": {}, "oversize": make([]byte, MaxSecretValueBytes+1)} {
		if _, err := buildSecretUpdate(f.genesis, 7, "db-password", 3, 1000, v, f.providerPub, f.consumer, f.tsi); err == nil {
			t.Errorf("%s value accepted", name)
		}
	}
}

// The PUT carries the envelope as the body, and the four headers the mailbox
// reads, unchanged.
func TestPutSecretUpdateSendsTheMailboxSurface(t *testing.T) {
	f := newSUFixture(t)
	req, err := buildSecretUpdate(f.genesis, 7, "db-password", 3, 1000, []byte("v"), f.providerPub, f.consumer, f.tsi)
	if err != nil {
		t.Fatal(err)
	}
	var gotPath string
	var gotBody []byte
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		gotBody = buf.Bytes()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	status, err := putSecretUpdate(t.Context(), srv.Client(), srv.URL+"/", 7, req)
	if err != nil || status != http.StatusOK {
		t.Fatalf("status = %d, err = %v", status, err)
	}
	if want := "/secret-updates/7/" + hex.EncodeToString(req.SecretID[:]); gotPath != want {
		t.Fatalf("path = %q, want %q", gotPath, want)
	}
	if !bytes.Equal(gotBody, req.Envelope) {
		t.Fatal("body is not the envelope")
	}
	if gotHeaders.Get("X-OpenInfra-Secret-Version") != "3" || gotHeaders.Get("X-OpenInfra-Secret-Not-After") != "1000" {
		t.Fatalf("version or deadline header wrong: %v", gotHeaders)
	}
	if gotHeaders.Get("X-OpenInfra-Secret-TSI-Signature") != hex.EncodeToString(req.TSISig) {
		t.Fatal("TSI signature header wrong")
	}
	if gotHeaders.Get("X-OpenInfra-Consumer-Signature") != hex.EncodeToString(req.ConsumerSig) {
		t.Fatal("consumer signature header wrong")
	}
}

// A mailbox refusal is returned to the caller as a status, not hidden.
func TestPutSecretUpdateReturnsTheRefusalStatus(t *testing.T) {
	f := newSUFixture(t)
	req, err := buildSecretUpdate(f.genesis, 7, "db-password", 3, 1000, []byte("v"), f.providerPub, f.consumer, f.tsi)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "mailbox: stale", http.StatusConflict)
	}))
	defer srv.Close()
	status, err := putSecretUpdate(t.Context(), srv.Client(), srv.URL, 7, req)
	if err != nil || status != http.StatusConflict {
		t.Fatalf("status = %d, err = %v; want 409", status, err)
	}
}

func TestSecretUpdateNamesMissingFlags(t *testing.T) {
	err := runSecretUpdate(nil)
	if err == nil || !strings.Contains(err.Error(), "--wallet") || !strings.Contains(err.Error(), "--tsi-seed") {
		t.Fatalf("err = %v; want the missing flags named", err)
	}
}
