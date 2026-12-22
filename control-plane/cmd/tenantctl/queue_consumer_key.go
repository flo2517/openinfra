package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/openinfra/network/internal/hybridkem"
)

// runQueueConsumerKey implements `tenantctl queue consumer-key --out <file>`.
// It makes the consumer's hybrid keypair (ADR-060): the private key goes into
// --out with mode 0600 and is never printed; the public key is printed as hex
// on standard output, for `queue send --consumer-key-file`. An existing --out
// is refused, so a key is never overwritten.
func runQueueConsumerKey(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tenantctl queue consumer-key", flag.ContinueOnError)
	out := fs.String("out", "", "where to write the consumer's private key (hex, mode 0600)")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("missing required flag: --out")
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("consumer-key: %s already exists; refusing to reuse it", *out)
		}
		return fmt.Errorf("consumer-key: create %s: %w", *out, err)
	}
	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		f.Close()
		os.Remove(*out)
		return fmt.Errorf("consumer-key: generate: %w", err)
	}
	if _, err := f.WriteString(hex.EncodeToString(sk.Bytes())); err != nil {
		f.Close()
		os.Remove(*out)
		return fmt.Errorf("consumer-key: write %s: %w", *out, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(*out)
		return fmt.Errorf("consumer-key: close %s: %w", *out, err)
	}
	fmt.Fprintln(stdout, hex.EncodeToString(pk.Bytes()))
	return nil
}
