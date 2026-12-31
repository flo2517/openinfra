package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/tenantkeystore"
)

// runQueueConsumerKey implements `tenantctl queue consumer-key --out <file>`.
// It makes the consumer's hybrid keypair (ADR-060). The private key is sealed
// under a passphrase in --out, as the wallet is (mode 0600, written atomically),
// and the public key is printed as hex on standard output, for
// `queue send --consumer-key-file`. An existing --out is refused, so a key is
// never overwritten. The passphrase is prompted, or read from stdin when it is
// not a terminal; `queue open --consumer-private-file` asks for it again.
func runQueueConsumerKey(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tenantctl queue consumer-key", flag.ContinueOnError)
	out := fs.String("out", "", "where to write the consumer's sealed private key (mode 0600)")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("missing required flag: --out")
	}
	// Refuse before the passphrase prompt: an existing file must cost the
	// user nothing, and must never be replaced.
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("consumer-key: %s already exists; refusing to reuse it", *out)
	}
	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		return fmt.Errorf("consumer-key: generate: %w", err)
	}
	seed := sk.Bytes()
	defer zeroBytes(seed)
	if len(seed) != tenantkeystore.SeedLen {
		return fmt.Errorf("consumer-key: private key is %d bytes, want %d", len(seed), tenantkeystore.SeedLen)
	}
	if err := sealAndWrite(seed, *out, false); err != nil {
		return fmt.Errorf("consumer-key: %w", err)
	}
	fmt.Fprintln(stdout, hex.EncodeToString(pk.Bytes()))
	return nil
}
