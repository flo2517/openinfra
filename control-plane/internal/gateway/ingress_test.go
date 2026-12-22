package gateway

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
)

func ingressSeed() []byte {
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x21 + i)
	}
	return seed
}

func ingressKey(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	k, err := compositesig.NewPrivateKey(compositesig.Composite65, ingressSeed())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ingressDraft() IngressDeclaration {
	return IngressDeclaration{
		Label: "shop", Lease: 7, Port: 443, Genesis: [32]byte{1},
		Gateway: [32]byte{9}, Revision: 3, Expiry: 9000,
	}
}

func TestSignedDeclarationVerifies(t *testing.T) {
	d, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDeclaration(d); err != nil {
		t.Fatalf("own declaration refused: %v", err)
	}
}

func TestDeclarationChangesAreRefused(t *testing.T) {
	good, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(d *IngressDeclaration){
		"label":    func(d *IngressDeclaration) { d.Label = "other" },
		"revision": func(d *IngressDeclaration) { d.Revision++ },
		"expiry":   func(d *IngressDeclaration) { d.Expiry++ },
		"lease":    func(d *IngressDeclaration) { d.Lease++ },
		"port":     func(d *IngressDeclaration) { d.Port++ },
		"genesis":  func(d *IngressDeclaration) { d.Genesis[0] ^= 1 },
		"gateway":  func(d *IngressDeclaration) { d.Gateway[0] ^= 1 },
		"account":  func(d *IngressDeclaration) { d.Account[0] ^= 1 },
		"suffix":   func(d *IngressDeclaration) { d.Suffix[0] ^= 1 },
	}
	for name, mutate := range cases {
		d := good
		mutate(&d)
		if err := VerifyDeclaration(d); err == nil {
			t.Errorf("%s changed and still verified", name)
		}
	}
}

func TestAnotherKeysSignatureIsRefused(t *testing.T) {
	good, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	other, err := compositesig.NewPrivateKey(compositesig.Composite65, bytes.Repeat([]byte{0x55}, 64))
	if err != nil {
		t.Fatal(err)
	}
	forged, err := Sign(other, ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	forged.CompositeKey = good.CompositeKey
	forged.Account = good.Account
	forged.Suffix = good.Suffix
	if err := VerifyDeclaration(forged); err == nil {
		t.Fatal("a signature by another key verified under the tenant's name")
	}
}

func TestMessageRefusesABadLabel(t *testing.T) {
	d := ingressDraft()
	d.Label = "Shop!"
	if _, err := d.Message(); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("bad label accepted: %v", err)
	}
}

func TestLabelRulesRefuseHostileLabels(t *testing.T) {
	for _, l := range []string{"-shop", "shop-", "xn--bank", "ab--cd", "Shop", "bank login", ""} {
		if ValidLabel(l) {
			t.Errorf("label %q accepted", l)
		}
	}
	for _, l := range []string{"shop", "a-b", "shop-2", "a--b"} {
		if !ValidLabel(l) {
			t.Errorf("label %q refused", l)
		}
	}
}

// GR4: the suffix binds the label, so two sites of one tenant do not share it.
func TestSuffixDependsOnTheLabel(t *testing.T) {
	pub := ingressKey(t).PublicKey()
	if SuffixOf(pub, "shop") == SuffixOf(pub, "blog") {
		t.Fatal("two labels of one key share a suffix")
	}
}

type ingressVector struct {
	Seed         string `json:"seed"`
	CompositeKey string `json:"composite_key"`
	Label        string `json:"label"`
	Suffix       string `json:"suffix"`
	Lease        uint64 `json:"lease"`
	Port         uint16 `json:"port"`
	Genesis      string `json:"genesis"`
	Account      string `json:"account"`
	Gateway      string `json:"gateway"`
	Revision     uint64 `json:"revision"`
	Expiry       uint64 `json:"expiry"`
	Message      string `json:"message"`
	Signature    string `json:"signature"`
}

func vectorDeclaration(t *testing.T, v ingressVector) IngressDeclaration {
	t.Helper()
	d := IngressDeclaration{Label: v.Label, Lease: v.Lease, Port: v.Port, Revision: v.Revision, Expiry: v.Expiry}
	copy(d.Suffix[:], mustHex(t, v.Suffix))
	copy(d.Genesis[:], mustHex(t, v.Genesis))
	copy(d.Account[:], mustHex(t, v.Account))
	copy(d.Gateway[:], mustHex(t, v.Gateway))
	d.CompositeKey = mustHex(t, v.CompositeKey)
	d.Signature = mustHex(t, v.Signature)
	return d
}

// TestWriteGoIngressVector regenerates testdata/ingress-go.json when
// OPENINFRA_WRITE_INGRESS_VECTOR=1 is set. The Rust side verifies it.
func TestWriteGoIngressVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_INGRESS_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_INGRESS_VECTOR=1 to regenerate")
	}
	d, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := d.Message()
	if err != nil {
		t.Fatal(err)
	}
	v := ingressVector{
		Seed: hex.EncodeToString(ingressSeed()), CompositeKey: hex.EncodeToString(d.CompositeKey),
		Label: d.Label, Suffix: hex.EncodeToString(d.Suffix[:]), Lease: d.Lease, Port: d.Port,
		Genesis: hex.EncodeToString(d.Genesis[:]), Account: hex.EncodeToString(d.Account[:]),
		Gateway: hex.EncodeToString(d.Gateway[:]), Revision: d.Revision, Expiry: d.Expiry,
		Message: hex.EncodeToString(msg), Signature: hex.EncodeToString(d.Signature),
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(filepath.Join("testdata", "ingress-go.json"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVerifiesTheGoIngressVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ingress-go.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v ingressVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d := vectorDeclaration(t, v)
	if err := VerifyDeclaration(d); err != nil {
		t.Fatalf("the vector does not verify: %v", err)
	}
	msg, err := d.Message()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(msg) != v.Message {
		t.Fatal("the message encoding changed")
	}
}

// --- revision store (GR6, GR6b, GR6c, GR6d) ---

type storeClock struct{ t time.Time }

func (c *storeClock) now() time.Time { return c.t }

func openStore(t *testing.T, path string, c *storeClock) *RevisionStore {
	t.Helper()
	s, err := OpenRevisionStore(path, c.now)
	if err != nil {
		t.Fatal(err)
	}
	s.minInterval = 0
	return s
}

func TestStoreRefusesAStaleOrConflictingRevision(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	s := openStore(t, filepath.Join(t.TempDir(), "rev.log"), c)
	defer s.Close()
	gw := [32]byte{9}
	dA, dB := [32]byte{1}, [32]byte{2}
	if err := s.Accept(7, gw, 2, dA); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, gw, 2, dB); !errors.Is(err, ErrIngressRevision) {
		t.Fatalf("same revision, other content: %v", err)
	}
	if err := s.Accept(7, gw, 1, dA); !errors.Is(err, ErrIngressRevision) {
		t.Fatalf("older revision: %v", err)
	}
}

// GR6c: after a restart the current declaration is accepted again, with no change.
func TestTheCurrentDeclarationIsAcceptedAgainAfterARestart(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	gw := [32]byte{9}
	d := [32]byte{1}
	s := openStore(t, path, c)
	if err := s.Accept(7, gw, 5, d); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2 := openStore(t, path, c)
	defer s2.Close()
	if err := s2.Accept(7, gw, 5, d); err != nil {
		t.Fatalf("the same declaration refused after restart: %v", err)
	}
	if err := s2.Accept(7, gw, 4, d); !errors.Is(err, ErrIngressRevision) {
		t.Fatalf("an older revision accepted after restart: %v", err)
	}
}

// GR6b: revisions are counted per (lease, gateway). A revision for one gateway
// does not block or advance another gateway's stream.
func TestRevisionsAreCountedPerGateway(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	s := openStore(t, filepath.Join(t.TempDir(), "rev.log"), c)
	defer s.Close()
	gwA, gwB := [32]byte{1}, [32]byte{2}
	if err := s.Accept(7, gwA, 9, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, gwB, 1, [32]byte{2}); err != nil {
		t.Fatalf("another gateway's stream was blocked: %v", err)
	}
}

// GR6d: a second process cannot share the store.
func TestTheStoreIsLockedAgainstASecondProcess(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	defer s.Close()
	if _, err := OpenRevisionStore(path, c.now); !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("a second open was not refused: %v", err)
	}
}

func TestWritesAreRateLimitedPerPair(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	s := openStore(t, filepath.Join(t.TempDir(), "rev.log"), c)
	defer s.Close()
	s.minInterval = 10 * time.Second
	gw := [32]byte{9}
	if err := s.Accept(7, gw, 1, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, gw, 2, [32]byte{2}); !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("a second write inside the interval was accepted: %v", err)
	}
	c.t = c.t.Add(11 * time.Second)
	if err := s.Accept(7, gw, 2, [32]byte{2}); err != nil {
		t.Fatalf("a write after the interval was refused: %v", err)
	}
}

func TestForgetDropsEveryGatewayOfALeaseAndSurvivesARestart(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	_ = s.Accept(7, [32]byte{1}, 1, [32]byte{1})
	_ = s.Accept(7, [32]byte{2}, 1, [32]byte{2})
	_ = s.Accept(8, [32]byte{1}, 1, [32]byte{3})
	if err := s.Forget(7); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2 := openStore(t, path, c)
	defer s2.Close()
	if _, ok := s2.Last(7, [32]byte{1}); ok {
		t.Fatal("a forgotten lease is still recorded")
	}
	if _, ok := s2.Last(8, [32]byte{1}); !ok {
		t.Fatal("another lease was dropped")
	}
}

// Compaction keeps the log bounded when one pair is rewritten many times; the
// live entries survive a restart.
func TestTheLogIsCompactedAndStillLoads(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	for i := uint64(1); i <= 1500; i++ {
		if err := s.Accept(7, [32]byte{9}, i, [32]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := uint64(1); i <= 20; i++ {
		if err := s.Accept(i, [32]byte{8}, 1, [32]byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s2 := openStore(t, path, c)
	defer s2.Close()
	if last, ok := s2.Last(7, [32]byte{9}); !ok || last != 1500 {
		t.Fatalf("the live revision was lost in compaction: %d %v", last, ok)
	}
	for i := uint64(1); i <= 20; i++ {
		if _, ok := s2.Last(i, [32]byte{8}); !ok {
			t.Fatalf("lease %d lost in compaction", i)
		}
	}
	if s2.lines > compactAfter {
		t.Fatalf("the log was not compacted: %d lines", s2.lines)
	}
}
