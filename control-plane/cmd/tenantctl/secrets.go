package main

// `tenantctl secrets` manages the tenant secrets root (TSR) of ADR-051 §2:
//
//	tenantctl secrets init    --root tsr.key           create a root; prints its 24-word recovery phrase once
//	tenantctl secrets phrase  --root tsr.key           print the recovery phrase of an existing root
//	tenantctl secrets recover --root tsr.key           rebuild the seed file from a phrase read on stdin
//
// The root is the tenant's alone: there is no escrow and no server (ADR-051
// Q5, Q6). The seed file and the phrase are two backups of the same 32 bytes;
// losing both is losing every secret the root wraps. Nothing here touches the
// chain or the network.

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/openinfra/network/internal/tenantsecrets"

	"golang.org/x/term"
)

const secretsUsage = `usage: tenantctl secrets init --root <seed-file>
   or: tenantctl secrets phrase --root <seed-file>
   or: tenantctl secrets recover --root <seed-file>   (the 24-word phrase is read from stdin)`

func runSecrets(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(stderr, secretsUsage)
		return errors.New("a `secrets` subcommand is required (`init`, `phrase` or `recover`)")
	}
	flags := flag.NewFlagSet("tenantctl secrets "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	rootPath := flags.String("root", "", "the tenant secrets root seed file (32 bytes, mode 0600; never overwritten)")
	switch args[0] {
	case "init", "phrase", "recover":
	default:
		fmt.Fprintln(stderr, secretsUsage)
		return fmt.Errorf("unknown `secrets` subcommand %q (only `init`, `phrase` and `recover` exist)", args[0])
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *rootPath == "" {
		return errors.New("missing required flag: --root")
	}

	switch args[0] {
	case "init":
		root, err := tenantsecrets.GenerateRoot()
		if err != nil {
			return err
		}
		if err := saveTenantRoot(root, *rootPath); err != nil {
			return err
		}
		return printPhrase(root, stdout, stderr, "Secrets root created at "+*rootPath+".")
	case "phrase":
		root, err := loadTenantRoot(*rootPath)
		if err != nil {
			return err
		}
		return printPhrase(root, stdout, stderr, "")
	default: // recover
		// The phrase and the passphrase prompts that follow share one piped
		// stdin. A reader of its own would buffer the passphrase lines and
		// then lose them, so the process stdin goes through the shared reader.
		phraseReader := bufio.NewReader(stdin)
		if f, ok := stdin.(*os.File); ok && f == os.Stdin {
			phraseReader = stdinReader
		}
		phrase, err := readRecoveryPhrase(phraseReader, stdin)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read the recovery phrase: %w", err)
		}
		root, err := tenantsecrets.RootFromPhrase(phrase)
		if err != nil {
			return err
		}
		if err := saveTenantRoot(root, *rootPath); err != nil {
			return err
		}
		fmt.Fprintln(stderr, "Secrets root recovered to "+*rootPath+".")
		return nil
	}
}

// printPhrase writes the phrase to stdout (so it can be captured or piped) and
// the guidance to stderr. The phrase is never logged anywhere else.
func printPhrase(root *tenantsecrets.Root, stdout, stderr io.Writer, headline string) error {
	phrase, err := root.Phrase()
	if err != nil {
		return err
	}
	if headline != "" {
		fmt.Fprintln(stderr, headline)
	}
	fmt.Fprintln(stderr, "Write the recovery phrase down and keep it offline. Anyone holding it holds your secrets root;")
	fmt.Fprintln(stderr, "if you lose both the seed file and the phrase, your secrets history is unrecoverable (no escrow).")
	fmt.Fprintln(stdout, phrase)
	return nil
}

// repeatedFlag collects every occurrence of a repeatable string flag.
type repeatedFlag []string

func (f *repeatedFlag) String() string     { return strings.Join(*f, ",") }
func (f *repeatedFlag) Set(v string) error { *f = append(*f, v); return nil }

// readSecretFlags turns `--secret NAME=FILE` values into a validated secret
// set. The file is read as bytes (a trailing newline is part of the secret).
// The values stay in memory only; nothing here prints them, and an error names
// the secret's NAME and the file path, never its contents.
func readSecretFlags(specs []string) ([]tenantsecrets.Secret, error) {
	secrets := make([]tenantsecrets.Secret, 0, len(specs))
	for _, spec := range specs {
		name, path, ok := strings.Cut(spec, "=")
		if !ok || name == "" || path == "" {
			return nil, fmt.Errorf("--secret %q: want NAME=FILE", name)
		}
		if err := tenantsecrets.ValidateName(name); err != nil {
			return nil, err
		}
		value, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--secret %s: read %s: %w", name, path, err)
		}
		secrets = append(secrets, tenantsecrets.Secret{Name: name, Value: value})
	}
	if err := tenantsecrets.ValidateSet(secrets); err != nil {
		return nil, err
	}
	return secrets, nil
}

// readRecoveryPhrase reads the recovery phrase. Typed at a terminal, it is read without echo, so it does
// not stay in the scrollback; piped, it is read through the shared reader as before.
func readRecoveryPhrase(reader *bufio.Reader, stdin io.Reader) (string, error) {
	if f, ok := stdin.(*os.File); ok && f == os.Stdin && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(os.Stderr, "recovery phrase (typing is hidden): ")
		line, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(line) + "\n", err
	}
	return reader.ReadString('\n')
}
