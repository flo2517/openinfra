package ownname

import (
	"context"
	"encoding/binary"
	"testing"
)

// DN48: the query asks for AD, so a validating resolver sets AD in its answer (RFC 6840 §5.8).
func TestDN48TheQueryAsksForAD(t *testing.T) {
	q, err := buildQuery(1, "_openinfra.shop.example.com", typeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(q[2:])&0x0020 == 0 {
		t.Fatal("the query must set the AD bit")
	}
}

// DN49: REFUSED (and any code other than NOERROR and NXDOMAIN) is silence, not "absent".
func TestDN49RefusedIsSilenceNotAbsent(t *testing.T) {
	refused := func(context.Context, string, uint16) (response, error) {
		return response{rcode: 5}, nil
	}
	if r := replyFor(context.Background(), refused, "_openinfra.shop.example.com"); r.Answered {
		t.Fatalf("a REFUSED answer must not count as a reply: %+v", r)
	}
	if _, answered := (NetResolver{}).IsCNAME(context.Background(), "x.example.com"); answered {
		t.Fatal("an unreachable resolver is not an answer")
	}
}

// DN52: a vote needs an answer, not the AD flag. AD is required only by the start check.
func TestDN52AVoteDoesNotNeedAD(t *testing.T) {
	want := [32]byte{0x42}
	with := []string{"v=oi4 h=" + hexOf(want)}
	replies := [Resolvers]Reply{
		{Answered: true, Records: [][]string{with}, AD: false},
		{Answered: true, Records: [][]string{with}, AD: false},
		{Answered: true, Records: [][]string{{"other"}}, AD: false},
	}
	if got := Agree(replies, want); got != AgreedPresent {
		t.Fatalf("two unsigned answers that hold the string must agree: got %v", got)
	}
	if ResolverUsable(Reply{Answered: true, Servfail: true}, Reply{Answered: true, AD: false}) {
		t.Fatal("the start check still requires AD from the well-signed name")
	}
}

// DN50: two addresses of one operator count once, so three resolvers need three operators.
func TestDN50ThreeOperatorsNotThreeAddresses(t *testing.T) {
	if err := CheckOperators([]string{"cloudflare", "cloudflare", "google"}); err == nil {
		t.Fatal("two resolvers of one operator must be refused")
	}
	if err := CheckOperators([]string{"cloudflare", "google", ""}); err == nil {
		t.Fatal("an unnamed operator must be refused")
	}
	if err := CheckOperators([]string{"cloudflare", "google", "quad9"}); err != nil {
		t.Fatalf("three operators pass: %v", err)
	}
	if op, ok := OperatorOf("1.0.0.1"); !ok || op != "cloudflare" {
		t.Fatalf("1.0.0.1 is cloudflare: %q %v", op, ok)
	}
}

// DN44: a lease that declares a new record for a name replaces its older record in the same step.
func TestDN44ANewRecordOfTheSameLeaseReplacesTheOld(t *testing.T) {
	table := NewTable(100, 100, 100, "gateway.test", func(uint64) bool { return true }, func(string, uint64) {})
	if err := table.Open("shop.example.com", Entry{Tenant: "acct", Lease: 7, Declaration: "old"}); err != nil {
		t.Fatal(err)
	}
	if err := table.Open("shop.example.com", Entry{Tenant: "acct", Lease: 7, Declaration: "new"}); err != nil {
		t.Fatal(err)
	}
	st := table.StateOf("shop.example.com")
	if len(st.Decls) != 1 || st.Decls[0] != "new" {
		t.Fatalf("the lease must keep one record, the new one: %v", st.Decls)
	}
}

func hexOf(h [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range h {
		out[2*i], out[2*i+1] = digits[b>>4], digits[b&15]
	}
	return string(out)
}
