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
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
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
	flag.Parse()
	if *file == "" || *providerID == "" || *keyHex == "" {
		return fmt.Errorf("-file, -provider-id and -provider-key are required")
	}
	pinned, err := parsePinnedKey(*keyHex)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	envelopes, err := parseExport(raw)
	if err != nil {
		return err
	}
	report, err := verifyExport(envelopes, *providerID, pinned)
	if err != nil {
		return err
	}
	printReport(report, len(envelopes))
	return nil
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
		fmt.Printf("  %q: %d entries up to sequence %d, the last one anchored to lease %d at block %s\n",
			subject.SubjectID, subject.Entries, subject.LastSequence, subject.LeaseID, hex.EncodeToString(subject.Anchor[:]))
	}
	fmt.Println("not checked offline: that each anchor block is finalized and canonical on chain, that no later event was left out of the export, and any second (post-quantum) signature")
}
