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

	"github.com/openinfra/network/internal/tenantsecrets"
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
		if err := root.Save(*rootPath); err != nil {
			return err
		}
		return printPhrase(root, stdout, stderr, "Secrets root created at "+*rootPath+".")
	case "phrase":
		root, err := tenantsecrets.LoadRoot(*rootPath)
		if err != nil {
			return err
		}
		return printPhrase(root, stdout, stderr, "")
	default: // recover
		phrase, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read the recovery phrase: %w", err)
		}
		root, err := tenantsecrets.RootFromPhrase(phrase)
		if err != nil {
			return err
		}
		if err := root.Save(*rootPath); err != nil {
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
