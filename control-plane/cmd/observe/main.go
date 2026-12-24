// Command observe is ADR-043's K9 client: it reconstructs one workload's
// current state from an exported, signed event log file, with no Control
// Plane, no Portal, no database and no network access.
//
// Usage:
//
//	observe -log workload.json -trust <hex-pubkey>[,<hex-pubkey>...]
//
// The log file is the output of portalindex.EncodeLog. Every entry must be
// signed by one of the trusted keys and the hash chain must be intact, or
// observe exits non-zero and prints nothing on stdout. Trusted keys are
// supplied by the operator, not read from the file: a file cannot vouch for
// its own signers.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/openinfra/network/internal/attestobserve"
	"github.com/openinfra/network/internal/portalindex"
)

// Exit status: 0 verified, 3 not verified, 4 the lease never started and its
// abandonment is verified (the result is printed for all three), 1 refused.
const (
	exitNotVerified  = 3
	exitNeverStarted = 4
)

var (
	errNotVerified  = errors.New("not verified")
	errNeverStarted = errors.New("never started")
)

// verdictError is nil only for the verdict of a workload that ran.
func verdictError(verdict string) error {
	switch verdict {
	case attestobserve.VerdictVerified:
		return nil
	case attestobserve.VerdictNeverStarted:
		return errNeverStarted
	default:
		return errNotVerified
	}
}

func main() {
	err := run(os.Args[1:], os.Stdout)
	switch {
	case err == nil:
	case errors.Is(err, errNotVerified):
		os.Exit(exitNotVerified)
	case errors.Is(err, errNeverStarted):
		os.Exit(exitNeverStarted)
	default:
		fmt.Fprintln(os.Stderr, "observe:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("observe", flag.ContinueOnError)
	logPath := flags.String("log", "", "path to an exported event log file (required)")
	trust := flags.String("trust", "", "comma-separated hex Ed25519 public keys to trust (required)")
	exportPath := flags.String("export", "", "attested mode: a k9export file for the STOPPED entry's anchor")
	provider := flags.String("provider", "", "attested mode: the lease's provider key, hex, from the chain")
	genesis := flags.String("genesis", "", "attested mode: the expected genesis hash, hex")
	subject := flags.String("subject", "", "attested mode: the full PROVIDER_ATTESTED subject, \"<provider id>:<workload id>\"")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *exportPath != "" {
		if *trust != "" {
			return errors.New("-trust is not used in attested mode: the provider key comes from -provider")
		}
		return runAttested(*logPath, *exportPath, *provider, *genesis, *subject, stdout)
	}
	if *logPath == "" {
		return errors.New("-log is required")
	}
	if *trust == "" {
		return errors.New("-trust is required: a log is never trusted on its own word")
	}

	data, err := os.ReadFile(*logPath)
	if err != nil {
		return err
	}
	entries, err := portalindex.DecodeLog(data)
	if err != nil {
		return err
	}
	trustedKeys, err := portalindex.ParseTrustedKeys(*trust)
	if err != nil {
		return err
	}
	view, err := portalindex.Project(entries, trustedKeys)
	if err != nil {
		return err
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(view)
}

// runAttested reads one lease's Agent-signed log and its tenant-call export,
// and prints the state, the signed stop reason, who asked, and one verdict.
// Nothing here reads the chain or a Control Plane. -provider is the lease's
// provider account (the chain account, not the join id); -subject is the full
// PROVIDER_ATTESTED subject id; -genesis is the expected genesis hash.
func runAttested(logPath, exportPath, provider, genesis, subject string, stdout io.Writer) error {
	if logPath == "" {
		return errors.New("-log is required in attested mode")
	}
	if provider == "" || genesis == "" || subject == "" {
		return errors.New("-provider, -genesis and -subject are required in attested mode")
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		return err
	}
	entries, err := portalindex.DecodeLog(logData)
	if err != nil {
		return err
	}
	exportData, err := os.ReadFile(exportPath)
	if err != nil {
		return err
	}
	export, err := attestobserve.ParseExport(exportData)
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(provider, "0x"))
	if err != nil || len(raw) != 32 {
		return errors.New("-provider must be 32 bytes of hex")
	}
	var key [32]byte
	copy(key[:], raw)
	result, err := attestobserve.Observe(entries, export, attestobserve.Options{Provider: key, Genesis: genesis, Subject: subject})
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		return err
	}
	return verdictError(result.Verdict)
}
