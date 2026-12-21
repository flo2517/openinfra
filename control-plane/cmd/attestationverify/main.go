// Command attestationverify lets a tenant check one provider's signed
// attestation chains without trusting the Control Plane's view (ADR-039
// Amendment 1, issue #339).
//
// Input is a JSON array of EventEnvelope messages (protojson), exported for
// one provider. The provider's Ed25519 public key is pinned by the caller,
// taken from the chain's provider registry, not from the export. The tool
// checks, offline:
//   - each entry's event_id, payload hash and signature (hash chain and sig),
//   - the links inside each workload's chain, from sequence 1,
//   - that every entry is signed by the pinned key and names the provider,
//   - that every entry carries a chain anchor with a non-empty block hash.
//
// It does not check that an anchor block is finalized or canonical. That
// needs chain state, which an offline tool does not have, so the report
// prints it as not checked. Exit status is non-zero on the first failure.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protojson"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "attestationverify:", err)
		os.Exit(1)
	}
}

func run() error {
	file := flag.String("file", "", "JSON array of EventEnvelope messages exported for one provider")
	providerID := flag.String("provider-id", "", "the provider id the chains must belong to")
	keyHex := flag.String("provider-key", "", "the provider's 32-byte Ed25519 public key, hex, pinned from the registry")
	agentAddr := flag.String("agent", "", "host:port of the provider's Agent; reads the chain from it instead of -file")
	agentCA := flag.String("agent-ca", "", "PEM CA to pin for the Agent's TLS; empty uses the system roots")
	tenantKeyFile := flag.String("tenant-key", "", "file holding the tenant's 32-byte Ed25519 seed, hex (agent mode)")
	genesisHex := flag.String("genesis-hash", "", "the chain's 32-byte genesis hash, hex (agent mode)")
	workloadID := flag.String("workload", "", "the workload whose chain to read (agent mode)")
	leaseID := flag.Uint64("lease", 0, "the lease the workload runs under; the tenant must be its consumer (agent mode)")
	flag.Parse()
	if *providerID == "" || *keyHex == "" {
		return fmt.Errorf("-provider-id and -provider-key are required")
	}
	pinned, err := parsePinnedKey(*keyHex)
	if err != nil {
		return err
	}
	var envelopes []*sharedv1.EventEnvelope
	switch {
	case *agentAddr != "":
		envelopes, err = readFromAgent(*agentAddr, *agentCA, *tenantKeyFile, *genesisHex, *workloadID, *leaseID, pinned)
		if err != nil {
			return err
		}
	case *file != "":
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		envelopes, err = parseExport(raw)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("give -file, or -agent with its tenant flags")
	}
	report, err := verifyExport(envelopes, *providerID, pinned)
	if err != nil {
		return err
	}
	printReport(report, len(envelopes))
	return nil
}

// readFromAgent reads one workload's chain from the provider's Agent, signing
// each request with the tenant's key. The provider's pinned key is the audience,
// so a request cannot be replayed to another provider.
func readFromAgent(addr, caFile, tenantKeyFile, genesisHex, workloadID string, leaseID uint64, provider [32]byte) ([]*sharedv1.EventEnvelope, error) {
	if tenantKeyFile == "" || genesisHex == "" || workloadID == "" || leaseID == 0 {
		return nil, fmt.Errorf("agent mode needs -tenant-key, -genesis-hash, -workload and -lease")
	}
	seedHex, err := os.ReadFile(tenantKeyFile)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("tenant key file must hold a 32-byte seed, hex")
	}
	genesis, err := parsePinnedKey(genesisHex)
	if err != nil {
		return nil, fmt.Errorf("genesis hash: %w", err)
	}
	creds, err := agentCredentials(caFile)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return fetchChain(ctx, conn, agentQuery{
		Key:        ed25519.NewKeyFromSeed(seed),
		Genesis:    genesis,
		Provider:   provider,
		WorkloadID: workloadID,
		LeaseID:    leaseID,
		TTL:        5 * time.Minute,
	}, time.Now)
}

// agentCredentials pins the given CA, or uses the system roots when none is given.
func agentCredentials(caFile string) (credentials.TransportCredentials, error) {
	if caFile == "" {
		return credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13}), nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("agent CA file holds no certificate")
	}
	return credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}), nil
}

func parsePinnedKey(keyHex string) ([32]byte, error) {
	var key [32]byte
	decoded, err := hex.DecodeString(keyHex)
	if err != nil {
		return key, fmt.Errorf("provider key is not hex: %w", err)
	}
	if len(decoded) != 32 {
		return key, fmt.Errorf("provider key must be 32 bytes, got %d", len(decoded))
	}
	copy(key[:], decoded)
	return key, nil
}

func parseExport(raw []byte) ([]*sharedv1.EventEnvelope, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("export is not a JSON array: %w", err)
	}
	envelopes := make([]*sharedv1.EventEnvelope, 0, len(items))
	for i, item := range items {
		var envelope sharedv1.EventEnvelope
		if err := (protojson.UnmarshalOptions{}).Unmarshal(item, &envelope); err != nil {
			return nil, fmt.Errorf("export item %d: %w", i, err)
		}
		envelopes = append(envelopes, &envelope)
	}
	return envelopes, nil
}

func printReport(report Report, total int) {
	fmt.Printf("provider %s: %d envelopes, %d workload chain(s) verified\n", report.ProviderID, total, len(report.Subjects))
	for _, subject := range report.Subjects {
		fmt.Printf("  %s: %d entries, anchored to lease %d at block %s\n",
			subject.SubjectID, subject.Entries, subject.LeaseID, hex.EncodeToString(subject.Anchor[:]))
	}
	fmt.Println("not checked offline: that each anchor block is finalized and canonical on chain")
}
