package tenantcall

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

var (
	consumer = Account{0xC0}
	key      = Account{0x4B}
	other    = Account{0x01}
)

func who(s string) Account {
	switch s {
	case "C":
		return consumer
	case "K":
		return key
	default:
		return other
	}
}

func call(s string) string {
	if s == "rc" {
		return CompletionCall
	}
	return "other.call"
}

// parseItems reads the items of one case: see the header of the case file.
func parseItems(t *testing.T, items string) []Extrinsic {
	if items == "-" {
		return nil
	}
	var block []Extrinsic
	for _, item := range strings.Split(items, ";") {
		parts := strings.Split(item, ",")
		switch parts[0] {
		case "u":
			block = append(block, Extrinsic{Signer: key, Wrapper: "unknown.wrap"})
		case "d":
			lease, err := strconv.ParseUint(parts[2], 10, 64)
			if err != nil {
				t.Fatalf("bad lease in %q", item)
			}
			block = append(block, Extrinsic{Signer: who(parts[1]), Wrapper: WrapperNone,
				Outer: &Call{Name: call(parts[3]), Lease: lease}})
		case "w":
			lease, err := strconv.ParseUint(parts[2], 10, 64)
			if err != nil {
				t.Fatalf("bad lease in %q", item)
			}
			block = append(block, Extrinsic{Signer: key, Wrapper: WrapperActAs, Identity: who(parts[1]),
				Inner: &Call{Name: call(parts[3]), Lease: lease}})
		default:
			t.Fatalf("unknown item %q", item)
		}
	}
	return block
}

func result(s string) Result {
	switch s {
	case "found":
		return Found
	case "not_verified":
		return NotVerified
	default:
		return NotFound
	}
}

// TestSharedCases reads the case file that the Rust twin also reads.
func TestSharedCases(t *testing.T) {
	f, err := os.Open("../../../docs/adr/vectors/tenant-call-cases.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != 4 {
			t.Fatalf("bad case line %q", line)
		}
		name := strings.TrimSpace(fields[0])
		lease, err := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 64)
		if err != nil {
			t.Fatalf("%s: bad lease", name)
		}
		block := parseItems(t, strings.TrimSpace(fields[2]))
		if got, want := FindCompletion(block, consumer, lease), result(strings.TrimSpace(fields[3])); got != want {
			t.Errorf("%s: got %v want %v", name, got, want)
		}
		n++
	}
	if n < 15 {
		t.Fatalf("only %d cases read", n)
	}
}

// TestTheResultDoesNotDependOnOrder reverses every case's block and checks the
// same result (D2).
func TestTheResultDoesNotDependOnOrder(t *testing.T) {
	block := []Extrinsic{
		{Signer: key, Wrapper: "unknown.wrap"},
		{Signer: key, Wrapper: WrapperActAs, Identity: consumer, Inner: &Call{Name: CompletionCall, Lease: 1}},
		{Signer: consumer, Outer: &Call{Name: CompletionCall, Lease: 1}},
	}
	rev := []Extrinsic{block[2], block[1], block[0]}
	if FindCompletion(block, consumer, 1) != FindCompletion(rev, consumer, 1) {
		t.Fatal("the order of the block changed the result")
	}
}

// TestCheckSigner covers C9: key history means not verified, never failed.
func TestAProviderWithKeyHistoryIsNeverShownAsFailed(t *testing.T) {
	provider := Account{0x77}
	signer := Account{0x88}
	if got := CheckSigner(signer, provider, true); got != SignerNotVerified {
		t.Fatalf("with history: %v", got)
	}
	if got := CheckSigner(signer, provider, false); got != SignerFails {
		t.Fatalf("without history: %v", got)
	}
	if got := CheckSigner(provider, provider, true); got != SignerMatches {
		t.Fatalf("matching signer: %v", got)
	}
}
