package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/openinfra/network/pkg/tenantclient"
)

// The network a wallet signs for. The chain's identity comes from the RPC node,
// so a tenant pointed at the wrong node would sign for another network without
// noticing (audit #341, EF4). Every signing command therefore takes its genesis
// from resolveSigningGenesis, or, where it names the genesis itself, from
// checkStoredGenesis:
//
//   - --genesis <hex>, or the OPENINFRA_GENESIS environment variable, names the
//     genesis, and the node must report it;
//   - otherwise the wallet's pin decides. The pin is <wallet>.genesis, next to the
//     wallet. The first use stores the node's genesis and says so on stderr; later
//     uses refuse a node that reports another genesis;
//   - --accept-genesis re-pins the wallet to what the node reports, on purpose.

const genesisEnvVar = "OPENINFRA_GENESIS"

// genesisOptions are the genesis flags a signing command takes.
type genesisOptions struct {
	Explicit string // --genesis, or OPENINFRA_GENESIS
	Accept   bool   // --accept-genesis
}

// genesisFlags registers --genesis and --accept-genesis on a command's flag set.
func genesisFlags(fs *flag.FlagSet) *genesisOptions {
	opts := &genesisOptions{}
	fs.StringVar(&opts.Explicit, "genesis", "", "the chain's genesis hash, 32 bytes of hex: the node must report it, and the wallet is pinned to it (or set "+genesisEnvVar+")")
	fs.BoolVar(&opts.Accept, "accept-genesis", false, "re-pin this wallet to the genesis the node reports (only when you mean to use that network)")
	return opts
}

// explicitGenesis is the genesis the command names, from --genesis or the
// environment, or nil when neither is set. Two different values are refused.
func (o genesisOptions) explicitGenesis() (*[32]byte, error) {
	raw := strings.TrimSpace(o.Explicit)
	if env := strings.TrimSpace(os.Getenv(genesisEnvVar)); env != "" {
		if raw != "" {
			a, errA := parseGenesisHex(raw)
			b, errB := parseGenesisHex(env)
			if errA != nil || errB != nil || *a != *b {
				return nil, fmt.Errorf("--genesis and %s name different genesis hashes", genesisEnvVar)
			}
		}
		raw = env
	}
	if raw == "" {
		return nil, nil
	}
	return parseGenesisHex(raw)
}

func parseGenesisHex(raw string) (*[32]byte, error) {
	decoded, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(raw), "0x"))
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("the genesis hash must be 32 bytes of hex")
	}
	var out [32]byte
	copy(out[:], decoded)
	return &out, nil
}

// genesisPinPath is the file that holds the genesis a wallet is pinned to.
func genesisPinPath(walletPath string) string {
	return walletPath + ".genesis"
}

// readGenesisPin returns the wallet's pinned genesis, or nil when it has none yet.
func readGenesisPin(walletPath string) (*[32]byte, error) {
	raw, err := os.ReadFile(genesisPinPath(walletPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", genesisPinPath(walletPath), err)
	}
	pinned, err := parseGenesisHex(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s does not hold a genesis hash (delete it to pin again): %w", genesisPinPath(walletPath), err)
	}
	return pinned, nil
}

// writeGenesisPin stores the pin atomically: a temporary file in the wallet's
// folder, mode 0600, synced, then renamed over the pin, so a crash leaves either
// the old pin or the new one, never a half-written file.
func writeGenesisPin(walletPath string, genesis [32]byte) error {
	path := genesisPinPath(walletPath)
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once the rename has moved it
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(hex.EncodeToString(genesis[:]) + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// resolveSigningGenesis is the one genesis a signing command signs for. It
// checks the node against the named genesis and the wallet's pin, pins the
// client, and returns the genesis. Every signing command goes through it.
func resolveSigningGenesis(ctx context.Context, client *tenantclient.Client, walletPath string, opts genesisOptions, stderr io.Writer) ([32]byte, error) {
	node, err := client.GenesisHash(ctx)
	if err != nil {
		return [32]byte{}, fmt.Errorf("read the chain's genesis: %w", err)
	}
	explicit, err := opts.explicitGenesis()
	if err != nil {
		return [32]byte{}, err
	}
	if explicit != nil && node != *explicit {
		return [32]byte{}, fmt.Errorf("the node reports genesis %x, but the command names %x: refusing to sign", node, *explicit)
	}
	stored, err := readGenesisPin(walletPath)
	if err != nil {
		return [32]byte{}, err
	}
	if stored != nil && explicit != nil && *stored != *explicit && !opts.Accept {
		return [32]byte{}, fmt.Errorf("the wallet is pinned to genesis %x but the command names %x: refusing to sign (--accept-genesis re-pins it)", *stored, *explicit)
	}

	want := node
	switch {
	case opts.Accept:
		want = node
	case explicit != nil:
		want = *explicit
	case stored != nil:
		want = *stored
	}
	if want != node {
		return [32]byte{}, fmt.Errorf("the node reports genesis %x, the wallet is pinned to %x: refusing to sign (a tenant who means to use this network passes --accept-genesis)", node, want)
	}
	if stored == nil || *stored != want {
		if err := writeGenesisPin(walletPath, want); err != nil {
			return [32]byte{}, fmt.Errorf("pin the wallet to genesis %x: %w", want, err)
		}
		fmt.Fprintf(stderr, "tenantctl: pinned %s to chain genesis %x (later runs refuse a different one)\n", walletPath, want)
	}
	client.PinGenesis(want)
	return want, nil
}

// checkStoredGenesis is for a command that names its genesis but does not read
// the chain (queue send, ack, receive and recover). A wallet with a pin must name
// that genesis, unless accept re-pins it on purpose. A wallet with no pin is
// pinned to the one named here, on first use. The command does not ask a node, so
// the first named value is what the pin records: name the genesis of the network
// you mean to use before the first send.
func checkStoredGenesis(walletPath string, genesis [32]byte, accept bool) error {
	stored, err := readGenesisPin(walletPath)
	if err != nil {
		return err
	}
	if stored != nil && *stored == genesis {
		return nil
	}
	if stored != nil && !accept {
		return fmt.Errorf("the wallet is pinned to genesis %x but the command names %x: refusing to sign. "+
			"To move this wallet to %x, run the same command again with --accept-genesis. It re-pins the wallet, so do it only for the network you mean to use",
			*stored, genesis, genesis)
	}
	if err := writeGenesisPin(walletPath, genesis); err != nil {
		return fmt.Errorf("pin the wallet to genesis %x: %w", genesis, err)
	}
	if stored != nil {
		fmt.Fprintf(os.Stderr, "tenantctl: re-pinned %s to genesis %x (--accept-genesis)\n", walletPath, genesis)
	} else {
		fmt.Fprintf(os.Stderr, "tenantctl: pinned %s to genesis %x (later runs refuse a different one)\n", walletPath, genesis)
	}
	return nil
}
