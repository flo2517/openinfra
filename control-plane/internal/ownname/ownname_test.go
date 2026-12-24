package ownname

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func rec(s ...string) [][]string { return [][]string{s} }

func hashOf(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

func TestCanonicalFullNames(t *testing.T) {
	for _, ok := range []string{"shop.example.com", "example.com", "a-b.c1.example", "xn--bcher-kva.example"} {
		if err := ValidateFullName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	long := strings.Repeat("a", 63) + ".example"
	for _, bad := range []string{"", "Shop.example.com", "shop.example.com.", "localhost", "-a.example", "a-.example",
		"a..example", "sh_op.example", "shop example.com", "ünï.example", long + strings.Repeat(".b", 120), strings.Repeat("a", 64) + ".example"} {
		if err := ValidateFullName(bad); err == nil {
			t.Errorf("%q accepted, want refused", bad)
		}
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
		KeyASCII   string `json:"composite_key_ascii"`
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
	got := RecordHash(g, v.FullName, []byte(v.KeyASCII), s)
	if hex.EncodeToString(got[:]) != v.HHex {
		t.Fatalf("h = %x, want %s", got, v.HHex)
	}
}

func TestHashBindsEachInput(t *testing.T) {
	var g, s [32]byte
	base := RecordHash(g, "shop.example.com", []byte("k"), s)
	if RecordHash(hashOf(1), "shop.example.com", []byte("k"), s) == base {
		t.Error("genesis not bound")
	}
	if RecordHash(g, "other.example.com", []byte("k"), s) == base {
		t.Error("name not bound")
	}
	if RecordHash(g, "shop.example.com", []byte("K"), s) == base {
		t.Error("key not bound")
	}
	if RecordHash(g, "shop.example.com", []byte("k"), hashOf(2)) == base {
		t.Error("salt not bound")
	}
}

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

func TestTwoAgreeingRepliesPass(t *testing.T) {
	h := hashOf(3)
	present := Reply{Answered: true, Records: rec(RecordString(h))}
	absent := Reply{Answered: true, Records: rec("unrelated")}
	silent := Reply{}
	servfail := Reply{Answered: true, Servfail: true}
	if Agree([]Reply{present, present, absent}, h) != AgreedPresent {
		t.Error("two present of three: want AgreedPresent")
	}
	if Agree([]Reply{present, silent, silent}, h) != Unknown {
		t.Error("one answer alone must not agree")
	}
	if Agree([]Reply{present, absent, silent}, h) != Unknown {
		t.Error("disagreeing answers must give no agreed answer")
	}
	if Agree([]Reply{absent, absent, present}, h) != AgreedAbsent {
		t.Error("two absent of three: want AgreedAbsent")
	}
	if Agree([]Reply{present, servfail, silent}, h) != Unknown {
		t.Error("SERVFAIL and silence must not count")
	}
}

func TestAnotherAccountsStringIsNotAConflict(t *testing.T) {
	mine, other := hashOf(4), hashOf(5)
	both := Reply{Answered: true, Records: [][]string{{RecordString(mine)}, {RecordString(other)}}}
	if Agree([]Reply{both, both, both}, mine) != AgreedPresent {
		t.Fatal("each declaration counts only its own string")
	}
	if Agree([]Reply{both, both, both}, hashOf(6)) != AgreedAbsent {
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

var t0 = time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)

func TestRouteRows(t *testing.T) {
	// Row 1: agreed present, nobody else routed: open.
	st := Next(State{}, Input{Now: t0, Mine: AgreedPresent})
	if !st.Routed {
		t.Fatal("row 1: not opened")
	}
	// Row 2: another routed with its string present: this one stays closed.
	st = Next(State{}, Input{Now: t0, Mine: AgreedPresent, OtherRouted: true, OtherPresent: true})
	if st.Routed {
		t.Fatal("row 2: opened over another route")
	}
	// Row 3: routed string absent, another valid string present: close at once.
	st = Next(State{Routed: true}, Input{Now: t0, Mine: AgreedAbsent, OtherPresent: true})
	if st.Routed {
		t.Fatal("row 3: not closed at once")
	}
	// Row 4: routed string absent, nobody else: one hour, then closed.
	st = Next(State{Routed: true}, Input{Now: t0, Mine: AgreedAbsent})
	if !st.Routed || st.AbsentSince != t0 {
		t.Fatal("row 4: grace did not start")
	}
	st = Next(st, Input{Now: t0.Add(59 * time.Minute), Mine: AgreedAbsent})
	if !st.Routed {
		t.Fatal("row 4: closed before the hour")
	}
	st = Next(st, Input{Now: t0.Add(time.Hour), Mine: AgreedAbsent})
	if st.Routed {
		t.Fatal("row 4: still open after the hour")
	}
}

func TestAHolderChangeIsNotBlockedBySilence(t *testing.T) {
	// The seller's string is absent (agreed), the buyer's present (agreed): the seller closes at once.
	seller := Next(State{Routed: true}, Input{Now: t0, Mine: AgreedAbsent, OtherPresent: true})
	buyer := Next(State{}, Input{Now: t0, Mine: AgreedPresent, OtherRouted: true, OtherPresent: true})
	if seller.Routed {
		t.Fatal("seller kept the route")
	}
	if buyer.Routed {
		t.Fatal("buyer opened before the seller was closed in the same check")
	}
	// On the next check the buyer's string is agreed present and nobody else is routed.
	buyer = Next(buyer, Input{Now: t0.Add(5 * time.Minute), Mine: AgreedPresent})
	if !buyer.Routed {
		t.Fatal("buyer not opened once the seller is closed")
	}
}

func TestNoAgreedAnswerKeepsTheLastStateForADay(t *testing.T) {
	st := Next(State{}, Input{Now: t0, Mine: AgreedPresent})
	st = Next(st, Input{Now: t0.Add(23 * time.Hour), Mine: Unknown})
	if !st.Routed {
		t.Fatal("closed before 24 hours without agreement")
	}
	st = Next(st, Input{Now: t0.Add(24 * time.Hour), Mine: Unknown})
	if st.Routed {
		t.Fatal("still open after 24 hours without agreement")
	}
}

func TestARestartNeitherOpensNorRestartsThePeriod(t *testing.T) {
	// A route open on disk, last agreed 10 hours ago, restart with no agreed answer yet:
	// it stays open for what is left of the 24 hours, and the period is not restarted.
	disk := State{Routed: true, LastAgreed: t0.Add(-10 * time.Hour)}
	st := Next(disk, Input{Now: t0, Mine: Unknown})
	if !st.Routed || !st.LastAgreed.Equal(disk.LastAgreed) {
		t.Fatal("restart changed the route or restarted the period")
	}
	// A name that was closed on disk does not open without an agreed answer.
	if Next(State{LastAgreed: t0.Add(-time.Hour)}, Input{Now: t0, Mine: Unknown}).Routed {
		t.Fatal("a closed name opened without an agreed answer")
	}
}

func TestQuotaUsedUpCloses(t *testing.T) {
	// A check put off by a limit counts as no agreed answer, so the 24-hour rule applies.
	st := State{Routed: true, LastAgreed: t0.Add(-25 * time.Hour)}
	if Next(st, Input{Now: t0, Mine: Unknown}).Routed {
		t.Fatal("quota used up kept the route past 24 hours")
	}
}
