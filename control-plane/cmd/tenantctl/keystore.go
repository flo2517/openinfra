package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantwallet"
)

// Wallet seeds are read through loadWalletSeed (ADR-062 §3.1-§3.2):
//   - the file must not be readable by group or other;
//   - an encrypted keystore is opened with a passphrase (prompted, never argv);
//   - a legacy raw 32-byte seed still works, with a warning, until
//     `tenantctl keystore migrate` replaces it.

// loadWalletSeed returns the 32-byte seed at path. The caller zeroes it. The
// rules live in pkg/tenantwallet, shared with the Terraform provider.
func loadWalletSeed(path string) ([]byte, error) {
	return tenantwallet.LoadSeed(path, promptPassphrase, os.Stderr)
}

// runKeystore dispatches `tenantctl keystore new|migrate`.
func runKeystore(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: tenantctl keystore new --out <file> | tenantctl keystore migrate --wallet <seed-file>")
	}
	switch args[0] {
	case "new":
		return runKeystoreNew(args[1:])
	case "migrate":
		return runKeystoreMigrate(args[1:])
	case "observation":
		return runKeystoreObservation(args[1:])
	default:
		return fmt.Errorf("unknown keystore command %q (want new, migrate or observation)", args[0])
	}
}

// runKeystoreNew creates a fresh random seed inside an encrypted keystore.
func runKeystoreNew(args []string) error {
	flags := flag.NewFlagSet("tenantctl keystore new", flag.ExitOnError)
	out := flags.String("out", "", "path of the new keystore file (must not exist)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("missing required flag: --out")
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite it", *out)
	}
	seed := make([]byte, tenantkeystore.SeedLen)
	defer zeroBytes(seed)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("random seed: %w", err)
	}
	if err := sealAndWrite(seed, *out, false); err != nil {
		return err
	}
	printAccountNotice(seed, *out)
	return nil
}

// runKeystoreMigrate encrypts an existing plaintext seed in place.
func runKeystoreMigrate(args []string) error {
	flags := flag.NewFlagSet("tenantctl keystore migrate", flag.ExitOnError)
	walletPath := flags.String("wallet", "", "the plaintext 32-byte seed file to encrypt")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" {
		return errors.New("missing required flag: --wallet")
	}
	info, err := os.Stat(*walletPath)
	if err != nil {
		return fmt.Errorf("read the wallet seed: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("wallet file %s has mode %04o; chmod 600 it before migrating", *walletPath, info.Mode().Perm())
	}
	blob, err := os.ReadFile(*walletPath)
	if err != nil {
		return fmt.Errorf("read the wallet seed: %w", err)
	}
	if tenantkeystore.IsEncrypted(blob) {
		return fmt.Errorf("%s is already an encrypted keystore", *walletPath)
	}
	if len(blob) != tenantkeystore.SeedLen {
		return fmt.Errorf("%s is not a %d-byte seed", *walletPath, tenantkeystore.SeedLen)
	}
	seed := make([]byte, len(blob))
	copy(seed, blob)
	zeroBytes(blob)
	defer zeroBytes(seed)
	// One passphrase seals the wallet and the ML-DSA seed beside it: a sealed wallet
	// refuses an unsealed seed file, so the seed must not be left plaintext.
	pass, err := promptNewPassphrase()
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	if err := migrateMLDSASeed(mldsaSeedPath(*walletPath), pass); err != nil {
		return err
	}
	if err := sealWithPassphrase(seed, *walletPath, pass, true); err != nil {
		return err
	}
	printAccountNotice(seed, *walletPath)
	return nil
}

// sealAndWrite prompts for a new passphrase (twice), seals seed, writes the
// keystore atomically with mode 0600, and, when replace is true, verifies
// it opens before replacing dest.
func sealAndWrite(seed []byte, dest string, replace bool) error {
	pass, err := promptNewPassphrase()
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	return sealWithPassphrase(seed, dest, pass, replace)
}

// sealWithPassphrase is sealAndWrite with the passphrase already given.
func sealWithPassphrase(seed []byte, dest string, pass []byte, replace bool) error {
	blob, err := tenantkeystore.Seal(seed, pass)
	if err != nil {
		return err
	}
	check, err := tenantkeystore.Open(blob, pass)
	if err != nil {
		return fmt.Errorf("self-check of the new keystore failed: %w", err)
	}
	zeroBytes(check)
	return writeAtomic(dest, blob, replace)
}

// writeAtomic writes blob to a temp file (0600) in dest's directory, fsyncs
// it, and renames it onto dest. Without replace it refuses an existing dest.
func writeAtomic(dest string, blob []byte, replace bool) error {
	// A symlink is followed: the rename would otherwise replace the link and
	// leave the old key in its target. A dangling link is written as it is.
	if resolved, err := filepath.EvalSymlinks(dest); err == nil {
		dest = resolved
	}
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dest)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp keystore: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp keystore: %w", err)
	}
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write keystore: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync keystore: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close keystore: %w", err)
	}
	if !replace {
		if _, err := os.Lstat(dest); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite it", dest)
		}
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return fmt.Errorf("install keystore: %w", err)
	}
	return nil
}

func printAccountNotice(seed []byte, path string) {
	account, err := tenantclient.AccountFromSeed(seed)
	if err == nil {
		fmt.Fprintf(os.Stderr, "tenantctl: keystore written to %s (account %x)\n", path, account[:])
	} else {
		fmt.Fprintf(os.Stderr, "tenantctl: keystore written to %s\n", path)
	}
	fmt.Fprintln(os.Stderr, "tenantctl: the passphrase and the keystore are both needed to sign. Losing the key without a prior rotation is unrecoverable (ADR-012 §4).")
}

// promptPassphrase reads a passphrase from the terminal without echo, or,
// when stdin is not a terminal, one line from stdin.
func promptPassphrase(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	var pass []byte
	var err error
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		pass, err = term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
	} else {
		pass, err = readLine(stdinReader)
	}
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	if len(pass) == 0 {
		return nil, errors.New("the passphrase must not be empty")
	}
	return pass, nil
}

func promptNewPassphrase() ([]byte, error) {
	first, err := promptPassphrase("New keystore passphrase: ")
	if err != nil {
		return nil, err
	}
	second, err := promptPassphrase("Repeat passphrase: ")
	if err != nil {
		zeroBytes(first)
		return nil, err
	}
	defer zeroBytes(second)
	if string(first) != string(second) {
		zeroBytes(first)
		return nil, errors.New("the passphrases do not match")
	}
	return first, nil
}

// stdinReader is shared by every prompt: a fresh bufio.Reader per line would
// buffer, and then lose, the following piped line (the passphrase repeat).
var stdinReader = bufio.NewReader(os.Stdin)

func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if errors.Is(err, io.EOF) && line == "" {
		return nil, errors.New("no passphrase on stdin")
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

// stdinIsTerminal reports whether a person can type a passphrase on stdin.
func stdinIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
