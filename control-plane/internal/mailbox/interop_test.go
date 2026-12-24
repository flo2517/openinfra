package mailbox

import (
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantsnapshot"
)

// The interop harness. The Rust driver's test (agent-snapshot, tests/mailbox_interop.rs) builds this
// package's test binary and starts it in two modes, so that the snapshot return route is exercised
// over HTTP by the Agent's own code. Both modes are skipped unless their environment variable is set,
// so ordinary test runs start no server.
//
// Serve mode serves the snapshot return route on a fake chain: one lease, active, with a provider whose
// present key the test sets over /control/present (hex, the Ed25519 half of the composite key) and the
// finalized height over /control/finalized (decimal). It prints "listening <addr>" when it is ready.
//
// Open mode is the tenant's client: for each mailbox URL and sequence it fetches the held record,
// checks its Ed25519 half under the present key, opens the sealed bytes under the snapshot's DEK, and
// decodes the summary, which must name the lease, the snapshot, the sequence and the chain.

func interopHex32(t *testing.T, name string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(os.Getenv(name))
	if err != nil || len(b) != 32 {
		t.Fatalf("%s must be 32 bytes of hex", name)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func interopLease(t *testing.T) uint64 {
	t.Helper()
	lease, err := strconv.ParseUint(os.Getenv("OPENINFRA_INTEROP_LEASE"), 10, 64)
	if err != nil {
		t.Fatalf("OPENINFRA_INTEROP_LEASE: %v", err)
	}
	return lease
}

func TestMailboxInteropServe(t *testing.T) {
	if os.Getenv("OPENINFRA_MAILBOX_INTEROP_SERVE") == "" {
		t.Skip("set OPENINFRA_MAILBOX_INTEROP_SERVE to serve the interop mailbox")
	}
	genesis := interopHex32(t, "OPENINFRA_INTEROP_GENESIS")
	account := interopHex32(t, "OPENINFRA_INTEROP_ACCOUNT")
	present := interopHex32(t, "OPENINFRA_INTEROP_PRESENT")
	lease := interopLease(t)
	chain := &meshChain{
		genesis:     genesis,
		finalized:   1000,
		leases:      map[uint64]LeaseFacts{lease: {State: LeaseStateActive, Provider: account, End: 1 << 30}},
		memberships: map[uint64]Membership{},
		present:     map[[32]byte][32]byte{account: present},
	}
	listen := os.Getenv("OPENINFRA_INTEROP_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(NewStore(8), chain, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.EnableSnapshotReturns(chain, genesis, 8)
	mux := http.NewServeMux()
	mux.HandleFunc("/control/present", func(w http.ResponseWriter, r *http.Request) {
		b, err := hex.DecodeString(strings.TrimSpace(readAll(r.Body)))
		if err != nil || len(b) != 32 {
			http.Error(w, "present must be 32 bytes of hex", http.StatusBadRequest)
			return
		}
		copy(present[:], b)
		chain.present[account] = present
	})
	mux.HandleFunc("/control/finalized", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.ParseUint(strings.TrimSpace(readAll(r.Body)), 10, 64)
		if err != nil {
			http.Error(w, "finalized must be decimal", http.StatusBadRequest)
			return
		}
		chain.finalized = n
	})
	mux.Handle("/", s.Handler())
	fmt.Printf("listening %s\n", ln.Addr())
	if err := http.Serve(ln, mux); err != nil {
		t.Fatal(err)
	}
}

func readAll(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 1024))
	return string(b)
}

func TestMailboxInteropOpen(t *testing.T) {
	if os.Getenv("OPENINFRA_MAILBOX_INTEROP_OPEN") == "" {
		t.Skip("set OPENINFRA_MAILBOX_INTEROP_OPEN to open the records the interop mailboxes hold")
	}
	dek := interopHex32(t, "OPENINFRA_INTEROP_DEK")
	genesis := interopHex32(t, "OPENINFRA_INTEROP_GENESIS")
	snapshot := interopHex32(t, "OPENINFRA_INTEROP_SNAPSHOT")
	present := interopHex32(t, "OPENINFRA_INTEROP_PRESENT")
	lease := interopLease(t)
	var sequences []uint64
	for _, part := range strings.Split(os.Getenv("OPENINFRA_INTEROP_SEQUENCES"), ",") {
		seq, err := strconv.ParseUint(strings.TrimSpace(part), 10, 64)
		if err != nil {
			t.Fatalf("OPENINFRA_INTEROP_SEQUENCES: %v", err)
		}
		sequences = append(sequences, seq)
	}
	urls := strings.Split(os.Getenv("OPENINFRA_INTEROP_URLS"), ",")
	if len(urls) == 0 || len(sequences) == 0 {
		t.Fatal("OPENINFRA_INTEROP_URLS and OPENINFRA_INTEROP_SEQUENCES must not be empty")
	}
	for _, base := range urls {
		for _, seq := range sequences {
			url := fmt.Sprintf("%s/snapshot-returns/%d/%d", base, lease, seq)
			resp, err := http.Get(url)
			if err != nil {
				t.Fatalf("GET %s: %v", url, err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("%s: %v", url, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s = %d, the mailbox must hold sequence %d", url, resp.StatusCode, seq)
			}
			rec, err := decodeSnapshotReturn(body)
			if err != nil {
				t.Fatalf("%s: the record does not decode: %v", url, err)
			}
			if rec.lease != lease || rec.sequence != seq || rec.genesis != genesis {
				t.Fatalf("%s: the record names another lease, sequence or chain", url)
			}
			if err := rec.verifyEd25519Half(present); err != nil {
				t.Fatalf("%s: the record's signature does not verify under the present key: %v", url, err)
			}
			if [32]byte(rec.fixed[42:74]) != snapshot {
				t.Fatalf("%s: the record names another snapshot", url)
			}
			sealed := body[len(rec.fixed)+len(rec.signature):]
			sealedHash := [32]byte(rec.fixed[82:114])
			manifest, err := tenantsnapshot.OpenReturn(dek, tenantsnapshot.ReturnIdentity{
				ChainGenesis:  genesis,
				LeaseID:       lease,
				SnapshotID:    snapshot,
				OrderSequence: seq,
			}, rec.bucket, sealedHash, sealed)
			if err != nil {
				t.Fatalf("%s: the sealed return does not open: %v", url, err)
			}
			summary, err := tenantsnapshot.DecodeSummaryV1(manifest)
			if err != nil {
				t.Fatalf("%s: the opened summary is not a valid summary: %v", url, err)
			}
			if summary.LeaseID != lease || summary.OrderSequence != seq || summary.SnapshotID != snapshot || summary.ChainGenesis != genesis {
				t.Fatalf("%s: the summary names another identity", url)
			}
			t.Logf("opened %s sequence %d: stream %d bytes in %d chunks", url, seq, summary.StreamLen, len(summary.Chunks))
		}
	}
}
