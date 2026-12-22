package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// runAccountPublicKey implements `tenantctl account public-key --wallet <file>`.
// It prints only public values: the chain account (what `tenantctl account`
// prints) and the composite public key that a queue policy names as a producer.
// Nothing secret is printed.
func runAccountPublicKey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("tenantctl account public-key", flag.ContinueOnError)
	walletPath := fs.String("wallet", "", "the tenant's wallet seed file or keystore")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" {
		return errors.New("usage: tenantctl account public-key --wallet <file>")
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	account, err := tenantclient.AccountFromSeed(seed)
	if err != nil {
		return err
	}
	ck, err := loadWalletComposite(*walletPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "account: %s\n", hex.EncodeToString(account[:]))
	fmt.Fprintf(out, "composite_public_key: %s\n", hex.EncodeToString(ck.PublicKey()))
	producerID := compositesig.ShortID(ck.PublicKey())
	fmt.Fprintf(out, "producer_id: %s\n", hex.EncodeToString(producerID[:]))
	return nil
}
