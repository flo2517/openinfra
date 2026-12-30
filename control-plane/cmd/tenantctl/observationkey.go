package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/tenantkeystore"
)

// The observation key (ADR-053 Amendment 4, choice 2) is the tenant's own X-Wing
// key pair. It is a 32-byte seed sealed in its own keystore file with the same
// passphrase scheme as the wallet seed, and never derived from the wallet key. Its
// public half is published in the lease's spec, so the Agent can seal batches to it.

// observationKeyHelp says where the file of --log-observation-key and --observation-key comes from.
const observationKeyHelp = "create the key once with `tenantctl keystore observation --out <keystore>`: it writes the public key to <keystore>.pub, and that .pub file is the one to give here"

// observationPublicKeyPath is where the public half of the keystore at path is written.
func observationPublicKeyPath(path string) string { return path + ".pub" }

// runKeystoreObservation creates a fresh observation key in an encrypted keystore, and
// prints its public half and writes it to <out>.pub, the file `submit --logs` and `logs-grant` take.
func runKeystoreObservation(args []string) error {
	flags := flag.NewFlagSet("tenantctl keystore observation", flag.ExitOnError)
	out := flags.String("out", "", "path of the new observation keystore (must not exist)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("missing required flag: --out")
	}
	publicPath := observationPublicKeyPath(*out)
	for _, path := range []string{*out, publicPath} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite it", path)
		}
	}
	seed := make([]byte, tenantkeystore.SeedLen)
	defer zeroBytes(seed)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("random seed: %w", err)
	}
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		return fmt.Errorf("observation key from seed: %w", err)
	}
	if err := sealAndWrite(seed, *out, false); err != nil {
		return err
	}
	public := hex.EncodeToString(sk.PublicKey().Bytes())
	fmt.Printf("observation public key (publish it in the lease spec): %s\n", public)
	if err := writeAtomic(publicPath, []byte(public+"\n"), false); err != nil {
		return fmt.Errorf("the keystore %s is ready, but its public key was not saved (save the hex above in a file yourself): %w", *out, err)
	}
	fmt.Printf("saved in %s: give that file to `submit --logs --log-observation-key` or `logs-grant --observation-key`\n", publicPath)
	return nil
}

// loadObservationKey opens the observation keystore at path with a prompted
// passphrase, under the same mode rule as the wallet seed.
func loadObservationKey(path string) (*hybridkem.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read the observation keystore: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("observation keystore %s has mode %04o; chmod 600 it", path, info.Mode().Perm())
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the observation keystore: %w", err)
	}
	pass, err := promptPassphrase("observation keystore passphrase: ")
	if err != nil {
		return nil, err
	}
	defer zeroBytes(pass)
	return observationKeyFromKeystore(blob, pass)
}

// observationKeyFromKeystore opens a sealed observation keystore and builds the key.
// The caller's passphrase is not kept; the seed is zeroed after use.
func observationKeyFromKeystore(blob, pass []byte) (*hybridkem.PrivateKey, error) {
	seed, err := tenantkeystore.Open(blob, pass)
	if err != nil {
		return nil, fmt.Errorf("open the observation keystore: %w", err)
	}
	defer zeroBytes(seed)
	return hybridkem.NewPrivateKey(seed)
}
