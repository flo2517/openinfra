package gateway

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
		Gateways: [][32]byte{{5}, {9}}, Revision: 3, Expiry: 9000,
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
	if !d.Listed([32]byte{9}) || d.Listed([32]byte{8}) {
		t.Fatal("the allowed list is not read correctly")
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
		"list":     func(d *IngressDeclaration) { d.Gateways = d.Gateways[:1] },
		"account":  func(d *IngressDeclaration) { d.Account[0] ^= 1 },
		"suffix":   func(d *IngressDeclaration) { d.Suffix[0] ^= 1 },
	}
	for name, mutate := range cases {
		d := good
		d.Gateways = append([][32]byte(nil), good.Gateways...)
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

func TestMessageRefusesUnsortedGateways(t *testing.T) {
	d := ingressDraft()
	d.Gateways = [][32]byte{{9}, {5}}
	if _, err := d.Message(); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("unsorted gateways accepted: %v", err)
	}
}

func TestMessageRefusesABadLabel(t *testing.T) {
	d := ingressDraft()
	d.Label = "Shop!"
	if _, err := d.Message(); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("bad label accepted: %v", err)
	}
}

func TestRevisionStoreSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "revisions.json")
	s, err := OpenRevisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, 2); !errors.Is(err, ErrIngressRevision) {
		t.Fatalf("a repeated revision was accepted: %v", err)
	}
	reopened, err := OpenRevisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if last, ok := reopened.Last(7); !ok || last != 2 {
		t.Fatalf("after restart last = %d, %v; want 2", last, ok)
	}
	if err := reopened.Accept(7, 1); !errors.Is(err, ErrIngressRevision) {
		t.Fatalf("an old revision replayed after restart: %v", err)
	}
	if err := reopened.Accept(7, 3); err != nil {
		t.Fatalf("a newer revision refused after restart: %v", err)
	}
}

type ingressVector struct {
	Seed         string   `json:"seed"`
	CompositeKey string   `json:"composite_key"`
	Label        string   `json:"label"`
	Suffix       string   `json:"suffix"`
	Lease        uint64   `json:"lease"`
	Port         uint16   `json:"port"`
	Genesis      string   `json:"genesis"`
	Account      string   `json:"account"`
	Gateways     []string `json:"gateways"`
	Revision     uint64   `json:"revision"`
	Expiry       uint64   `json:"expiry"`
	Message      string   `json:"message"`
	Signature    string   `json:"signature"`
}

func vectorDeclaration(t *testing.T, v ingressVector) IngressDeclaration {
	t.Helper()
	d := IngressDeclaration{Label: v.Label, Lease: v.Lease, Port: v.Port, Revision: v.Revision, Expiry: v.Expiry}
	copy(d.Suffix[:], mustHex(t, v.Suffix))
	copy(d.Genesis[:], mustHex(t, v.Genesis))
	copy(d.Account[:], mustHex(t, v.Account))
	for _, g := range v.Gateways {
		var a [32]byte
		copy(a[:], mustHex(t, g))
		d.Gateways = append(d.Gateways, a)
	}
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
	key := ingressKey(t)
	d, err := Sign(key, ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := d.Message()
	if err != nil {
		t.Fatal(err)
	}
	v := ingressVector{
		Seed:         hex.EncodeToString(ingressSeed()),
		CompositeKey: hex.EncodeToString(d.CompositeKey),
		Label:        d.Label,
		Suffix:       hex.EncodeToString(d.Suffix[:]),
		Lease:        d.Lease,
		Port:         d.Port,
		Genesis:      hex.EncodeToString(d.Genesis[:]),
		Account:      hex.EncodeToString(d.Account[:]),
		Revision:     d.Revision,
		Expiry:       d.Expiry,
		Message:      hex.EncodeToString(msg),
		Signature:    hex.EncodeToString(d.Signature),
	}
	for _, g := range d.Gateways {
		v.Gateways = append(v.Gateways, hex.EncodeToString(g[:]))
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
	key := ingressKey(t)
	pub := key.PublicKey()
	if SuffixOf(pub, "shop") == SuffixOf(pub, "blog") {
		t.Fatal("two labels of one key share a suffix")
	}
}

func TestForgetDropsALeaseAndSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "revisions.json")
	s, err := OpenRevisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Accept(7, 1)
	_ = s.Accept(8, 1)
	if err := s.Forget(7); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenRevisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.Last(7); ok {
		t.Fatal("a forgotten lease is still in the store")
	}
	if last, ok := reopened.Last(8); !ok || last != 1 {
		t.Fatal("another lease was dropped")
	}
}
