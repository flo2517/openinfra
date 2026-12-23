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

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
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
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *exportPath != "" {
		return runAttested(*logPath, *exportPath, *provider, *genesis, stdout)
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
// and prints the state with who signed what. Nothing here reads the chain or
// a Control Plane: the operator supplies the provider key and the genesis.
func runAttested(logPath, exportPath, provider, genesis string, stdout io.Writer) error {
	if logPath == "" {
		return errors.New("-log is required in attested mode")
	}
	if provider == "" || genesis == "" {
		return errors.New("-provider and -genesis are required in attested mode")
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
	result, err := attestobserve.Observe(entries, export, attestobserve.Options{Provider: key, Genesis: genesis})
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}
