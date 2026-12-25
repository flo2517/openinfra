package ownname

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func hashOf(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

// three builds exactly three replies.
func three(a, b, c Reply) [Resolvers]Reply { return [Resolvers]Reply{a, b, c} }

func present(h [32]byte) Reply {
	return Reply{Answered: true, AD: true, Records: [][]string{{RecordString(h)}}}
}
func absent() Reply   { return Reply{Answered: true, AD: true, Records: [][]string{{"unrelated"}}} }
func nameless() Reply { return Reply{Answered: true, AD: true} } // NXDOMAIN or no TXT at all
func silent() Reply   { return Reply{} }

func TestCanonicalFullNames(t *testing.T) {
	for _, ok := range []string{"shop.example.com", "example.com", "a-b.c1.example", "xn--bcher-kva.example"} {
		if err := ValidateFullName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	long := strings.Repeat("a", 63) + ".example"
	for _, bad := range []string{"", "Shop.example.com", "shop.example.com.", "localhost", "-a.example", "a-.example",
		"a..example", "sh_op.example", "shop example.com", "ünï.example", "192.168.1.1", "a.1234",
		long + strings.Repeat(".b", 120), strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("e", 64)} {
		if err := ValidateFullName(bad); err == nil {
			t.Errorf("%q accepted, want refused", bad)
		}
	}
	// 242 bytes is the most: "_openinfra." plus the name must fit in 253.
	at242 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 50)
	if len(at242) != 242 || ValidateFullName(at242) != nil {
		t.Fatalf("242 bytes refused (len %d)", len(at242))
	}
	if ValidateFullName(at242+"d") == nil {
		t.Fatal("243 bytes accepted")
	}
}

func TestRecordHashVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		GenesisHex string `json:"genesis_hex"`
		FullName   string `json:"full_name"`
		SaltHex    string `json:"salt_hex"`
		HHex       string `json:"h_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var g, s [32]byte
	gb, _ := hex.DecodeString(v.GenesisHex)
	sb, _ := hex.DecodeString(v.SaltHex)
	copy(g[:], gb)
	copy(s[:], sb)
	key := make([]byte, CompositeKeyLen)
	for i := range key {
		key[i] = byte(i % 251)
	}
	got, err := RecordHash(g, v.FullName, key, s)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got[:]) != v.HHex {
		t.Fatalf("h = %x, want %s", got, v.HHex)
	}
}

func TestRecordHashRefusesBadInputs(t *testing.T) {
	var g, s [32]byte
	key := make([]byte, CompositeKeyLen)
	if _, err := RecordHash(g, "Bad.example", key, s); err == nil {
		t.Error("a non-canonical name was hashed")
	}
	if _, err := RecordHash(g, "shop.example.com", key[:32], s); err != ErrKeyLength {
		t.Errorf("an Ed25519-only key was hashed: %v", err)
	}
}

func TestHashBindsEachInput(t *testing.T) {
	var g, s [32]byte
	key := make([]byte, CompositeKeyLen)
	base, _ := RecordHash(g, "shop.example.com", key, s)
	k2 := append([]byte(nil), key...)
	k2[0] = 1
	for name, h := range map[string][32]byte{
		"genesis": first(RecordHash(hashOf(1), "shop.example.com", key, s)),
		"name":    first(RecordHash(g, "other.example.com", key, s)),
		"key":     first(RecordHash(g, "shop.example.com", k2, s)),
		"salt":    first(RecordHash(g, "shop.example.com", key, hashOf(2))),
	} {
		if h == base {
			t.Errorf("%s not bound", name)
		}
	}
}

func first(h [32]byte, _ error) [32]byte { return h }

func TestOneMatchingStringIsEnough(t *testing.T) {
	h := hashOf(7)
	want := RecordString(h)
	set := [][]string{{"unrelated"}, {"v=oi4 h=", strings.Repeat("0", 64)}, {want[:20], want[20:]}}
	if !HasRecord(set, h) {
		t.Fatal("a set with one matching record (in two pieces) was not found")
	}
	if HasRecord([][]string{{want + " "}, {strings.ToUpper(want)}, {want[:len(want)-1]}}, h) {
		t.Fatal("a string that is not the exact form counted as a match")
	}
}

func TestAgreementNeedsTwoOfExactlyThree(t *testing.T) {
	h := hashOf(3)
	if Agree(three(present(h), present(h), absent()), h) != AgreedPresent {
		t.Error("two present of three: want AgreedPresent")
	}
	if Agree(three(present(h), silent(), silent()), h) != Unknown {
		t.Error("one answer alone must not agree")
	}
	if Agree(three(present(h), absent(), silent()), h) != Unknown {
		t.Error("disagreeing answers must give no agreed answer")
	}
	if Agree(three(absent(), nameless(), present(h)), h) != AgreedAbsent {
		t.Error("two absent of three: want AgreedAbsent")
	}
	if Agree(three(present(h), Reply{Answered: true, Servfail: true}, silent()), h) != Unknown {
		t.Error("SERVFAIL and silence must not count")
	}
}

func TestAnotherAccountsStringIsNotAConflict(t *testing.T) {
	mine, other := hashOf(4), hashOf(5)
	both := Reply{Answered: true, AD: true, Records: [][]string{{RecordString(mine)}, {RecordString(other)}}}
	if Agree(three(both, both, both), mine) != AgreedPresent {
		t.Fatal("each declaration counts only its own string")
	}
	if Agree(three(both, both, both), hashOf(6)) != AgreedAbsent {
		t.Fatal("a declaration without a string in the set is absent")
	}
}

func TestResolverStartCheck(t *testing.T) {
	bad := Reply{Answered: true, Servfail: true}
	good := Reply{Answered: true, AD: true}
	if !ResolverUsable(bad, good) {
		t.Error("a validating resolver was refused")
	}
	if ResolverUsable(Reply{Answered: true}, good) {
		t.Error("a resolver that accepts a bad signature was used")
	}
	if ResolverUsable(bad, Reply{Answered: true}) {
		t.Error("a resolver without the AD flag was used")
	}
	if ResolverUsable(Reply{}, good) {
		t.Error("a silent resolver was used")
	}
}

// Shared fixtures for the route tests: real replies go through Agree.
var t0 = time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)

func decls(seller, buyer [3]Reply, sh, bh [32]byte) []Decl {
	return []Decl{
		{ID: "seller", Outcome: Agree(seller, sh)},
		{ID: "buyer", Outcome: Agree(buyer, bh)},
	}
}

func TestDN12SellerRoutedWithALateResolver(t *testing.T) {
	// Resolver A has both strings, B only the buyer's, C is silent. The seller's
	// string is Unknown (one present, one absent), so the seller stays routed and
	// the buyer must not open beside it.
	sh, bh := hashOf(10), hashOf(11)
	both := Reply{Answered: true, AD: true, Records: [][]string{{RecordString(sh)}, {RecordString(bh)}}}
	onlyBuyer := Reply{Answered: true, AD: true, Records: [][]string{{RecordString(bh)}}}
	st := DecideName(NameState{Routed: "seller", LastAgreed: t0}, t0.Add(5*time.Minute),
		decls(three(both, onlyBuyer, silent()), three(both, onlyBuyer, silent()), sh, bh))
	if st.Routed != "seller" {
		t.Fatalf("routed %q, want seller only", st.Routed)
	}
}

func TestDN12NobodyRoutedTwoPresentOpensOne(t *testing.T) {
	sh, bh := hashOf(12), hashOf(13)
	d := decls(three(present(sh), present(sh), silent()), three(present(bh), present(bh), silent()), sh, bh)
	st := DecideName(NameState{}, t0, d)
	if st.Routed != "seller" {
		t.Fatalf("routed %q, want the one recorded first (seller)", st.Routed)
	}
}

func TestHolderChangeInOneRound(t *testing.T) {
	// The seller's string is agreed absent, the buyer's agreed present: the buyer is
	// routed in the same round, and the seller is closed with no grace.
	sh, bh := hashOf(14), hashOf(15)
	onlyBuyer := Reply{Answered: true, AD: true, Records: [][]string{{RecordString(bh)}}}
	d := decls(three(nameless(), nameless(), onlyBuyer), three(onlyBuyer, onlyBuyer, silent()), sh, bh)
	st := DecideName(NameState{Routed: "seller", LastAgreed: t0}, t0.Add(time.Minute), d)
	if st.Routed != "buyer" {
		t.Fatalf("routed %q, want buyer", st.Routed)
	}
}

func TestOneHourGraceAfterAnAgreedRemoval(t *testing.T) {
	sh := hashOf(16)
	gone := decls(three(nameless(), nameless(), silent()), three(silent(), silent(), silent()), sh, hashOf(17))
	st := DecideName(NameState{Routed: "seller", LastAgreed: t0}, t0, gone)
	if st.Routed != "seller" || !st.AbsentSince.Equal(t0) {
		t.Fatal("grace did not start at the agreed removal")
	}
	st = DecideName(st, t0.Add(59*time.Minute), gone)
	if st.Routed != "seller" {
		t.Fatal("closed before the hour")
	}
	st = DecideName(st, t0.Add(time.Hour), gone)
	if st.Routed != "" {
		t.Fatal("still open after the hour")
	}
}

func TestDN13TheHourDoesNotBecomeADay(t *testing.T) {
	// Removal agreed at t0, then no agreed answer. The route closes at one hour, not 24.
	st := NameState{Routed: "seller", LastAgreed: t0, AbsentSince: t0}
	unknown := decls(three(silent(), silent(), silent()), three(silent(), silent(), silent()), hashOf(18), hashOf(19))
	if DecideName(st, t0.Add(59*time.Minute), unknown).Routed == "" {
		t.Fatal("closed before the hour")
	}
	if DecideName(st, t0.Add(time.Hour), unknown).Routed != "" {
		t.Fatal("DN13: still open one hour after the agreed removal")
	}
}

func TestDN13AcrossARestart(t *testing.T) {
	// The state is read from disk: absence since t0, last agreed at t0. A restart
	// with no agreed answer at 61 minutes closes the route; it does not restart the hour.
	disk := NameState{Routed: "seller", LastAgreed: t0, AbsentSince: t0}
	none := decls(three(silent(), silent(), silent()), three(silent(), silent(), silent()), hashOf(20), hashOf(21))
	if DecideName(disk, t0.Add(61*time.Minute), none).Routed != "" {
		t.Fatal("a restart kept the route past the hour of absence")
	}
}

func TestNoAgreedAnswerKeepsTheLastStateForADay(t *testing.T) {
	none := decls(three(silent(), silent(), silent()), three(silent(), silent(), silent()), hashOf(22), hashOf(23))
	st := NameState{Routed: "seller", LastAgreed: t0}
	if DecideName(st, t0.Add(23*time.Hour), none).Routed == "" {
		t.Fatal("closed before 24 hours without agreement")
	}
	if DecideName(st, t0.Add(24*time.Hour), none).Routed != "" {
		t.Fatal("still open after 24 hours without agreement")
	}
}

func TestAClosedNameDoesNotOpenWithoutAnAgreedAnswer(t *testing.T) {
	none := decls(three(silent(), silent(), silent()), three(silent(), silent(), silent()), hashOf(24), hashOf(25))
	if DecideName(NameState{LastAgreed: t0}, t0, none).Routed != "" {
		t.Fatal("a closed name opened without an agreed answer")
	}
}

func TestQuotaUsedUpCloses(t *testing.T) {
	none := decls(three(silent(), silent(), silent()), three(silent(), silent(), silent()), hashOf(26), hashOf(27))
	st := NameState{Routed: "seller", LastAgreed: t0.Add(-25 * time.Hour)}
	if DecideName(st, t0, none).Routed != "" {
		t.Fatal("quota used up kept the route past 24 hours")
	}
}

func TestAClockSetBackCloses(t *testing.T) {
	sh := hashOf(28)
	p := decls(three(present(sh), present(sh), silent()), three(silent(), silent(), silent()), sh, hashOf(29))
	// The clock went back: the state is reset, and the present string opens again in
	// the same round, so the route is not cut for a whole round.
	st := DecideName(NameState{Routed: "seller", LastAgreed: t0.Add(time.Hour)}, t0, p)
	if st.Routed != "seller" || !st.LastAgreed.Equal(t0) {
		t.Fatalf("after a clock set back: routed %q, last agreed %v; want seller reopened at %v", st.Routed, st.LastAgreed, t0)
	}
}

func TestDN16EndedRouteClosesAtOnce(t *testing.T) {
	// The routed declaration is no longer in the list (ended, withdrawn, lease closed).
	// Its route closes at once, and the buyer whose string is present opens in the same round.
	bh := hashOf(30)
	buyerOnly := decls(three(silent(), silent(), silent()), three(present(bh), present(bh), silent()), hashOf(31), bh)
	buyerOnly = buyerOnly[1:] // the seller is no longer declared
	st := DecideName(NameState{Routed: "seller", LastAgreed: t0}, t0.Add(time.Minute), buyerOnly)
	if st.Routed != "buyer" {
		t.Fatalf("routed %q, want buyer in the same round (the ended route must not wait 24 hours)", st.Routed)
	}
}

func TestDN16EndedRouteWithNoOneElseCloses(t *testing.T) {
	none := decls(three(silent(), silent(), silent()), three(silent(), silent(), silent()), hashOf(32), hashOf(33))
	none = none[:0]
	st := DecideName(NameState{Routed: "seller", LastAgreed: t0}, t0.Add(time.Minute), none)
	if st.Routed != "" {
		t.Fatalf("routed %q after its declaration ended, want closed at once", st.Routed)
	}
}

func TestAClockSetBackOpensAPresentStringInTheSameRound(t *testing.T) {
	bh := hashOf(34)
	p := decls(three(silent(), silent(), silent()), three(present(bh), present(bh), silent()), hashOf(35), bh)
	p = p[1:]
	st := DecideName(NameState{Routed: "buyer", LastAgreed: t0.Add(time.Hour)}, t0, p)
	if st.Routed != "buyer" {
		t.Fatalf("routed %q after a clock set back, want buyer opened in the same round", st.Routed)
	}
}
