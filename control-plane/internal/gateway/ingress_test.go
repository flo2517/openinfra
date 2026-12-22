package gateway

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// fakeTimers records the store's scheduled flushes and runs them on demand.
type fakeTimers struct {
	durs    []time.Duration
	pending []func()
	stopped int
}

func (f *fakeTimers) schedule(d time.Duration, fn func()) func() {
	f.durs = append(f.durs, d)
	idx := len(f.pending)
	f.pending = append(f.pending, fn)
	return func() {
		f.stopped++
		if idx < len(f.pending) {
			f.pending[idx] = nil
		}
	}
}

// fire runs every scheduled flush that has not been stopped.
func (f *fakeTimers) fire() {
	ps := f.pending
	f.pending = nil
	for _, fn := range ps {
		if fn != nil {
			fn()
		}
	}
}

func diskLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.HasPrefix(l, "A ") {
			out = append(out, l)
		}
	}
	return out
}

func lineRevision(t *testing.T, line string) uint64 {
	t.Helper()
	f := strings.Fields(line)
	r, err := strconv.ParseUint(f[3], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A pair has a burst of three writes: a normal withdrawal is written at once.
func TestANormalWithdrawalIsWrittenAtOnce(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	defer s.Close()
	fake := &fakeTimers{}
	s.minInterval, s.schedule = 10*time.Second, fake.schedule
	gw := [32]byte{9}
	for r := uint64(1); r <= 2; r++ {
		if err := s.Accept(7, gw, r, [32]byte{byte(r)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := diskLines(t, path); len(got) != 2 || lineRevision(t, got[1]) != 2 {
		t.Fatalf("the withdrawal was not written at once: %v", got)
	}
	if len(fake.durs) != 0 {
		t.Fatal("a timer was armed for a write that had allowance")
	}
}

// Past the burst, a flood is deferred: the newest revision reaches the disk when
// the timer fires, with no decision and no FlushDue call.
func TestAFloodIsWrittenByTheTimerWithoutACaller(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	defer s.Close()
	fake := &fakeTimers{}
	s.minInterval, s.schedule = 10*time.Second, fake.schedule
	gw := [32]byte{9}
	for r := uint64(1); r <= 4; r++ {
		if err := s.Accept(7, gw, r, [32]byte{byte(r)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := diskLines(t, path); len(got) != DefaultWriteBurst {
		t.Fatalf("the burst was not %d immediate writes: %d", DefaultWriteBurst, len(got))
	}
	if len(fake.durs) != 1 || fake.durs[0] < 9*time.Second || fake.durs[0] > 11*time.Second {
		t.Fatalf("the deferred write was not scheduled for about one interval: %v", fake.durs)
	}
	c.t = c.t.Add(fake.durs[0])
	fake.fire()
	got := diskLines(t, path)
	if len(got) != DefaultWriteBurst+1 || lineRevision(t, got[len(got)-1]) != 4 {
		t.Fatalf("the timer did not write the newest revision: %v", got)
	}
}

// Close writes what is still pending and stops the timer.
func TestCloseWritesWhatIsPending(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	fake := &fakeTimers{}
	s.minInterval, s.schedule = 10*time.Second, fake.schedule
	gw := [32]byte{9}
	for r := uint64(1); r <= 5; r++ {
		if err := s.Accept(7, gw, r, [32]byte{byte(r)}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if fake.stopped == 0 {
		t.Fatal("the timer was not stopped on close")
	}
	s2 := openStore(t, path, c)
	defer s2.Close()
	if last, _ := s2.Last(7, gw); last != 5 {
		t.Fatalf("a pending revision was lost on close: %d", last)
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

// A torn last line (a crash during a write) is dropped; the rest loads.
func TestATornFinalLineIsTruncatedAndTheRestLoads(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	gw := [32]byte{9}
	good := fmt.Sprintf("A 7 %s 1 %s\n", hex.EncodeToString(gw[:]), hex.EncodeToString(make([]byte, 32)))
	if err := os.WriteFile(path, []byte(good+"A 7 0909"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, path, c)
	defer s.Close()
	if last, ok := s.Last(7, gw); !ok || last != 1 {
		t.Fatalf("the acknowledged line did not load: %d %v", last, ok)
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != good {
		t.Fatalf("the torn line was not truncated: %q", raw)
	}
}

// A damaged line anywhere but the end still fails the load.
func TestADamagedLineInTheMiddleFailsTheLoad(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	if err := os.WriteFile(path, []byte("garbage line\nA 7 00 1 00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRevisionStore(path, c.now); err == nil {
		t.Fatal("a damaged line in the middle loaded")
	}
}

// A failed compaction after a write does not fail the accepted revision: it is
// retried at the next write.
func TestAFailedCompactionStillReportsTheRevisionRecorded(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	defer s.Close()
	// Make the rename in the compaction fail: the path becomes a directory.
	for i := uint64(1); i < compactAfter-1; i++ {
		if err := s.Accept(i, [32]byte{9}, 1, [32]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(5000, [32]byte{9}, 1, [32]byte{0xEE}); err != nil {
		t.Fatalf("a recorded revision was reported as failed: %v", err)
	}
	if last, ok := s.Last(5000, [32]byte{9}); !ok || last != 1 {
		t.Fatal("the revision is not recorded")
	}
	if s.broken {
		t.Fatal("a compaction that never replaced the log broke the store")
	}
}

// GR6g: a compaction must not reset or use up another tenant's write allowance,
// and a withdrawal that waits for its allowance is still written by the snapshot.
func TestACompactionDoesNotUseUpAnotherTenantsAllowance(t *testing.T) {
	c := &storeClock{t: time.Unix(1, 0)}
	path := filepath.Join(t.TempDir(), "rev.log")
	s := openStore(t, path, c)
	defer s.Close()
	fake := &fakeTimers{}
	s.minInterval, s.schedule = 10*time.Second, fake.schedule
	gwA, gwB := [32]byte{1}, [32]byte{2}
	keyA, keyB := pairKey{1, gwA}, pairKey{2, gwB}

	// Tenant B spends its burst and has a withdrawal waiting for its allowance.
	for r := uint64(1); r <= 4; r++ {
		if err := s.Accept(2, gwB, r, [32]byte{byte(r), 0xB}); err != nil {
			t.Fatal(err)
		}
	}
	before := *s.buckets[keyB]

	// Tenant A's next write is the one that compacts the log.
	s.lines = compactAfter - 1
	if err := s.Accept(1, gwA, 1, [32]byte{0xA}); err != nil {
		t.Fatal(err)
	}
	if s.lines != len(s.live) {
		t.Fatal("the compaction did not run")
	}

	after := *s.buckets[keyB]
	if after.tokens != before.tokens || !after.last.Equal(before.last) {
		t.Fatalf("a compaction changed tenant B's allowance: %+v -> %+v", before, after)
	}
	// Tenant A paid for its own write, and its allowance was not refreshed by the compaction.
	if got := s.buckets[keyA].tokens; got != float64(DefaultWriteBurst-1) {
		t.Fatalf("tenant A's allowance was refreshed by the compaction: %v", got)
	}
	// Tenant B's waiting withdrawal went to disk in the snapshot, with no timer.
	found := false
	for _, l := range diskLines(t, path) {
		if strings.HasPrefix(l, "A 2 ") && lineRevision(t, l) == 4 {
			found = true
		}
	}
	if !found {
		t.Fatal("tenant B's waiting withdrawal is not on disk after the compaction")
	}
}
