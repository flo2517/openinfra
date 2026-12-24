package tenantcall

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The K9 reader rules, read from the shared case file that the Rust reader
// reads too (docs/adr/vectors/k9-reader-cases.txt).
func TestTheSharedK9CasesGiveTheSameAnswers(t *testing.T) {
	b, err := os.ReadFile("../../../docs/adr/vectors/k9-reader-cases.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) != 4 {
			t.Fatalf("bad row: %q", line)
		}
		kind, name, in, want := strings.TrimSpace(f[0]), strings.TrimSpace(f[1]), strings.TrimSpace(f[2]), strings.TrimSpace(f[3])
		got := runK9Case(t, kind, in)
		if got != want {
			t.Errorf("%s %s: got %q, want %q", kind, name, got, want)
		}
		n++
	}
	if n != 79 {
		t.Fatalf("read %d cases, the file has 79", n)
	}
}

func unhexOrDie(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func k9Scope(scope Scope) string {
	switch scope {
	case ScopeTenantSigned:
		return "tenant"
	case ScopeCustodial:
		return "custodial"
	default:
		return "not_verified"
	}
}

// k9Runtime takes an optional leading "@spec/tx" off a case's input.
func k9Runtime(t *testing.T, in string, spec, tx uint32) (uint32, uint32, string) {
	t.Helper()
	if !strings.HasPrefix(in, "@") {
		return spec, tx, in
	}
	head, rest, _ := strings.Cut(in, " ")
	if _, err := fmt.Sscanf(head, "@%d/%d", &spec, &tx); err != nil {
		t.Fatalf("runtime of case %q: %v", head, err)
	}
	return spec, tx, rest
}

func runK9Case(t *testing.T, kind, in string) string {
	t.Helper()
	switch kind {
	case "envelope":
		d, err := DecodeSignedExtrinsic(unhexOrDie(t, in))
		if err != nil {
			return "refused"
		}
		return fmt.Sprintf("ok %x %d %d %x", d.Signer, d.Nonce, d.Tip, d.Call)
	case "runtime":
		f := strings.Fields(in)
		spec, _ := strconv.ParseUint(f[0], 10, 32)
		tx, _ := strconv.ParseUint(f[1], 10, 32)
		if CheckRuntime(uint32(spec), uint32(tx)) != nil {
			return "refused"
		}
		return "ok"
	case "lease":
		l, err := DecodeLease(unhexOrDie(t, in))
		if err != nil {
			return "refused"
		}
		return fmt.Sprintf("ok %d %d %d", uint8(l.State), l.Start, l.End)
	case "scope":
		f := strings.Fields(in)
		var calls []ScheduleCall
		if f[0] != "-" {
			for _, c := range strings.Split(f[0], ";") {
				p := strings.Split(c, ":")
				v, _ := strconv.ParseUint(p[2], 10, 8)
				calls = append(calls, ScheduleCall{Signer: k9Account(p[0]), Hash: k9Hash(p[1]), Version: uint8(v)})
			}
		}
		var bridge Account
		if f[1] != "-" {
			bridge = k9Account(f[1])
		}
		return k9Scope(ScheduleScope(calls, k9Hash("H1"), k9Account(f[2]), bridge))
	case "schedules":
		spec, tx, in := k9Runtime(t, in, 36, 23)
		var raw [][]byte
		for _, item := range strings.Split(in, ";") {
			raw = append(raw, unhexOrDie(t, item))
		}
		calls, err := ReadSchedules(spec, tx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return k9Scope(ScheduleScope(calls, k9Hash("H1"), k9Account("C"), Account{}))
	case "terminal":
		f := strings.Fields(in)
		state, _ := strconv.ParseUint(f[0], 10, 8)
		term, _ := strconv.ParseUint(f[1], 10, 32)
		anchor, _ := strconv.ParseUint(f[2], 10, 32)
		l := Lease{State: LeaseState(state)}
		if TenantRequestedHolds(l, uint32(term), uint32(anchor), k9Result(f[3])) {
			return "holds"
		}
		return "not"
	case "answer":
		f := strings.Fields(in)
		state, _ := strconv.ParseUint(f[0], 10, 8)
		term, _ := strconv.ParseUint(f[1], 10, 32)
		anchor, _ := strconv.ParseUint(f[2], 10, 32)
		switch TenantRequestedAnswer(Lease{State: LeaseState(state)}, uint32(term), uint32(anchor), k9Result(f[3])) {
		case AnswerHolds:
			return "holds"
		case AnswerFailed:
			return "failed"
		default:
			return "not_verified"
		}
	case "block":
		spec, tx, in := k9Runtime(t, in, 32, 21)
		f := strings.Fields(in)
		lease, _ := strconv.ParseUint(f[0], 10, 64)
		var raw [][]byte
		if len(f) > 1 && f[1] != "-" {
			for _, item := range strings.Split(f[1], ";") {
				raw = append(raw, unhexOrDie(t, item))
			}
		}
		exts, err := ReadBlockFor(spec, tx, k9Account("C"), lease, raw)
		if err != nil {
			t.Fatal(err)
		}
		switch FindCompletion(exts, k9Account("C"), lease) {
		case Found:
			return "found"
		case NotVerified:
			return "not_verified"
		default:
			return "not_found"
		}
	}
	t.Fatalf("unknown kind %q", kind)
	return ""
}

func k9Account(token string) Account {
	var b byte
	switch token {
	case "C":
		b = 0xC0
	case "B":
		b = 0xB0
	default: // O
		b = 0x01
	}
	var a Account
	for i := range a {
		a[i] = b
	}
	return a
}

func k9Hash(token string) [32]byte {
	var h [32]byte
	if token == "H2" {
		for i := range h {
			h[i] = 0x99
		}
		return h
	}
	for i := range h {
		h[i] = 0x33
	}
	return h
}

func k9Result(token string) Result {
	switch token {
	case "found":
		return Found
	case "not_verified":
		return NotVerified
	default:
		return NotFound
	}
}
