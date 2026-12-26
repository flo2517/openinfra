package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// logGrantPartVector is sdk/vectors/log-grant-part.json. The Agent's test opens `sealed`, parses it and checks the
// grant in it (agent-chain log_grant_part.rs). All keys in it are test keys.
type logGrantPartVector struct {
	Description     string `json:"description"`
	Genesis         string `json:"genesis"`
	Lease           uint64 `json:"lease"`
	NotAfter        uint64 `json:"not_after"`
	ProviderSeed    string `json:"provider_seed"`
	ObservationSeed string `json:"observation_seed"`
	Address         string `json:"address"`
	Plain           string `json:"plain"`
	Sealed          string `json:"sealed"`
}

const logGrantVectorPath = "../../../sdk/vectors/log-grant-part.json"

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The part tenantctl builds is, byte for byte, the one the Agent's own test parses, and it is sealed under the info
// the Agent opens it with. Set UPDATE_LOG_GRANT_VECTOR=1 to write the file again after a change of the layout.
func TestTheLogGrantPartIsTheOneTheAgentParses(t *testing.T) {
	blob, err := os.ReadFile("../../../sdk/vectors/storage-write-grant.json")
	if err != nil {
		t.Fatal(err)
	}
	var shared struct {
		PublicKey string `json:"public_key"`
		Terms     struct {
			Nodes []string `json:"nodes"`
		} `json:"terms"`
		Cases []struct{ Expect, Body, Signature string } `json:"cases"`
	}
	if err := json.Unmarshal(blob, &shared); err != nil {
		t.Fatal(err)
	}
	if shared.Cases[0].Expect != "ok" {
		t.Fatal("the first shared case is not the accepted grant")
	}
	grant := tenantobjects.WriteGrant{
		Body: unhex(t, shared.Cases[0].Body), PublicKey: unhex(t, shared.PublicKey), Signature: unhex(t, shared.Cases[0].Signature),
	}
	v := logGrantPartVector{
		Description: "The log-grant part of ADR-068 Amendment 2: test keys only. plain is what tenantctl encodes, sealed is plain sealed to the provider key of provider_seed.",
		Genesis:     strings.Repeat("09", 32), Lease: 42, NotAfter: 1_900_000_000,
		ProviderSeed: strings.Repeat("41", 32), ObservationSeed: strings.Repeat("42", 32), Address: "127.0.0.1:50181",
	}
	var nodes []storagerecord.Record
	for _, n := range shared.Terms.Nodes {
		nodes = append(nodes, storagerecord.Record{Account: [32]byte(unhex(t, n)), Address: v.Address})
	}
	observation, err := hybridkem.NewPrivateKey(unhex(t, v.ObservationSeed))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := hybridkem.NewPrivateKey(unhex(t, v.ProviderSeed))
	if err != nil {
		t.Fatal(err)
	}
	genesis := [32]byte(unhex(t, v.Genesis))
	plain, err := encodeLogGrantPart(v.NotAfter, grant, nodes, observation.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_LOG_GRANT_VECTOR") == "1" {
		sealed, err := sealLogGrant(provider.PublicKey(), genesis, v.Lease, plain)
		if err != nil {
			t.Fatal(err)
		}
		v.Plain, v.Sealed = hex.EncodeToString(plain), hex.EncodeToString(sealed)
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logGrantVectorPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	blob, err = os.ReadFile(logGrantVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var have logGrantPartVector
	if err := json.Unmarshal(blob, &have); err != nil {
		t.Fatal(err)
	}
	if have.Plain != hex.EncodeToString(plain) {
		t.Fatal("tenantctl encodes another part than the shared vector")
	}
	opened, err := hybridkem.Open(provider, logGrantSealInfo(genesis, have.Lease), unhex(t, have.Sealed))
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("the shared sealed part does not open to the plaintext: %v", err)
	}
}

// What is PUT to the mailbox carries the tenant's observation key, and the not_after inside the part is the frame's.
func TestThePartThatIsSentCarriesTheObservationKeyAndTheFramesNotAfter(t *testing.T) {
	var frame []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		frame, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	p := testPlan(t, []string{srv.URL})
	recipient, provider, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p.Recipient = recipient
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	consumer := [32]byte(p.Consumer.Public().(ed25519.PublicKey))
	notAfter, sealed, ok := envelopesig.LogGrant.VerifyFrame(p.Genesis, p.Lease, frame, consumer)
	if !ok {
		t.Fatal("the frame does not verify")
	}
	plain, err := hybridkem.Open(provider, logGrantSealInfo(p.Genesis, p.Lease), sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(plain, append([]byte("OILG"), 2)) {
		t.Fatalf("the part starts with %x", plain[:5])
	}
	if got := uint64(plain[5]) | uint64(plain[6])<<8 | uint64(plain[7])<<16 | uint64(plain[8])<<24; got != notAfter&0xffffffff {
		t.Fatalf("the part's not_after is %d, the frame's %d", got, notAfter)
	}
	if !bytes.HasSuffix(plain, p.Observation.Bytes()) {
		t.Fatal("the part does not end with the observation public key")
	}
	p.Observation = nil
	p.CopyPath = filepath.Join(t.TempDir(), "other.copy")
	if err := issueLogGrant(context.Background(), p); err == nil {
		t.Fatal("a grant without an observation key was issued")
	}
}

// observationKeyFile is a file with a valid observation public key, for the commands that need one.
func observationKeyFile(t *testing.T) string {
	t.Helper()
	public, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "observation.pub")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(public.Bytes())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A grant sent again keeps the key it was made with, so another observation key is refused, not ignored.
func TestAGrantIsNotSentAgainForAnotherObservationKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) }))
	defer srv.Close()
	p := testPlan(t, []string{srv.URL})
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if err := checkCopyObservation(p.CopyPath, true, p.Observation, io.Discard); err != nil {
		t.Fatalf("the same key: %v", err)
	}
	other, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCopyObservation(p.CopyPath, true, other, io.Discard); err == nil || !strings.Contains(err.Error(), "--renew") {
		t.Fatalf("another key on a grant that is sent again: %v", err)
	}
	var note bytes.Buffer
	if err := checkCopyObservation(p.CopyPath, false, other, &note); err != nil || !strings.Contains(note.String(), "keep it") {
		t.Fatalf("a renewal with another key: %v, %q", err, note.String())
	}
	old := filepath.Join(t.TempDir(), "old.copy")
	if err := os.WriteFile(old, []byte(`{"frame":"aa"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkCopyObservation(old, true, other, io.Discard); err == nil {
		t.Fatal("a copy that names no observation key was sent again")
	}
}

func TestAnObservationKeyFileThatIsNotOneIsRefused(t *testing.T) {
	if _, err := loadObservationPublicKey(observationKeyFile(t)); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"", "zz", strings.Repeat("07", 32)} {
		path := filepath.Join(t.TempDir(), "bad.pub")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadObservationPublicKey(path); err == nil || !strings.Contains(err.Error(), observationKeyHelp) {
			t.Fatalf("%q as an observation public key: got %v, want a refusal that says where the key comes from", content, err)
		}
	}
}
