package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/tenantclient"
)

// runImageKey dispatches `tenantctl image-key new --out <file>` (ADR-052 §4:
// the tenant's own composite signing key for workload images, kept apart from
// the wallet seed).
func runImageKey(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "new" {
		return errors.New("usage: tenantctl image-key new --out <file>")
	}
	flags := flag.NewFlagSet("image-key new", flag.ContinueOnError)
	outPath := flags.String("out", "", "where to write the new composite signing key (mode 0600; an existing file is never replaced)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *outPath == "" {
		return errors.New("image-key new: --out is required")
	}
	publicKey, err := tenantclient.CreateImageSigningKey(*outPath)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "image signing key written to %s\npublisher_public_key: %x\n", *outPath, publicKey)
	return err
}
