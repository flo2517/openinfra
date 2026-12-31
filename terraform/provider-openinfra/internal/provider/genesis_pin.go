package provider

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The network a wallet signs for (audit #341, EF4). The chain's identity comes
// from the RPC node, so a configuration pointed at the wrong node would sign for
// another network without noticing. Create resolves the genesis here before it
// salts or submits anything:
//   - the genesis attribute, or OPENINFRA_GENESIS, names it, and the node must
//     report it;
//   - otherwise the wallet's pin decides. The pin is <wallet>.genesis, next to the
//     wallet file and never the seed. The first use stores the node's genesis; a
//     later use refuses a node that reports another one;
//   - accept_genesis = true re-pins the wallet to what the node reports, on purpose.
//
// The same rules as tenantctl (control-plane/cmd/tenantctl/genesis_pin.go).

// GenesisEnv names the environment variable that carries the expected genesis.
const GenesisEnv = "OPENINFRA_GENESIS"

func pinPath(walletPath string) string {
	return walletPath + ".genesis"
}

func parseGenesis(raw, what string) ([32]byte, error) {
	var out [32]byte
	decoded, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(raw), "0x"))
	if err != nil || len(decoded) != 32 {
		return out, fmt.Errorf("%s must be 32 bytes of hex", what)
	}
	copy(out[:], decoded)
	return out, nil
}

// namedGenesis is the genesis the configuration names, from the attribute or
// the environment, or false when neither is set. Two different values are refused.
func namedGenesis(attribute string) ([32]byte, bool, error) {
	env := strings.TrimSpace(os.Getenv(GenesisEnv))
	attr := strings.TrimSpace(attribute)
	if attr != "" && env != "" {
		a, errA := parseGenesis(attr, "the genesis attribute")
		b, errB := parseGenesis(env, GenesisEnv)
		if errA != nil || errB != nil || a != b {
			return [32]byte{}, false, fmt.Errorf("the genesis attribute and %s name different genesis hashes", GenesisEnv)
		}
	}
	raw := attr
	if env != "" {
		raw = env
	}
	if raw == "" {
		return [32]byte{}, false, nil
	}
	g, err := parseGenesis(raw, "the genesis")
	return g, err == nil, err
}

// readPin returns the wallet's pinned genesis, or false when it has none yet.
func readPin(walletPath string) ([32]byte, bool, error) {
	raw, err := os.ReadFile(pinPath(walletPath))
	if errors.Is(err, os.ErrNotExist) {
		return [32]byte{}, false, nil
	}
	if err != nil {
		return [32]byte{}, false, fmt.Errorf("read %s: %w", pinPath(walletPath), err)
	}
	pinned, err := parseGenesis(string(raw), pinPath(walletPath))
	if err != nil {
		return [32]byte{}, false, fmt.Errorf("%w (delete it to pin again)", err)
	}
	return pinned, true, nil
}

// writePin stores the pin atomically: a temporary file in the wallet's folder,
// mode 0600, synced, then renamed into place.
func writePin(walletPath string, genesis [32]byte) error {
	path := pinPath(walletPath)
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once renamed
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

// resolveGenesis is the genesis Create signs for. node is what the chain reports.
// It returns the notice to show when the wallet is pinned for the first time or
// re-pinned.
func resolveGenesis(node [32]byte, walletPath, attribute string, accept bool) ([32]byte, string, error) {
	explicit, named, err := namedGenesis(attribute)
	if err != nil {
		return [32]byte{}, "", err
	}
	if named && node != explicit {
		return [32]byte{}, "", fmt.Errorf("the node reports genesis %x, but the configuration names %x: refusing to sign", node, explicit)
	}
	stored, pinned, err := readPin(walletPath)
	if err != nil {
		return [32]byte{}, "", err
	}
	if pinned && named && stored != explicit && !accept {
		return [32]byte{}, "", fmt.Errorf("the wallet is pinned to genesis %x but the configuration names %x: refusing to sign (accept_genesis re-pins it)", stored, explicit)
	}
	want := node
	switch {
	case accept:
		want = node
	case named:
		want = explicit
	case pinned:
		want = stored
	}
	if want != node {
		return [32]byte{}, "", fmt.Errorf("the node reports genesis %x, the wallet is pinned to %x: refusing to sign (accept_genesis re-pins the wallet to the node)", node, want)
	}
	if pinned && stored == want {
		return want, "", nil
	}
	if err := writePin(walletPath, want); err != nil {
		return [32]byte{}, "", fmt.Errorf("pin the wallet to genesis %x: %w", want, err)
	}
	return want, fmt.Sprintf("pinned %s to chain genesis %x (later runs refuse a different one)", walletPath, want), nil
}

// checkGenesis refuses a node of another network for a workload that already
// exists. The genesis the configuration names decides; without one, the wallet's
// pin does. It never writes the pin. known is false when neither names a network,
// as for a state read on a machine that never held the wallet's pin.
func checkGenesis(node [32]byte, walletPath, attribute string) (known bool, err error) {
	want, known, err := namedGenesis(attribute)
	if err != nil {
		return false, err
	}
	if !known {
		if want, known, err = readPin(walletPath); err != nil || !known {
			return false, err
		}
	}
	if node != want {
		return true, fmt.Errorf("the node reports genesis %x, but this workload's network is %x: its lease can be neither read nor stopped there (check the chain address, or name the network with %s)", node, want, GenesisEnv)
	}
	return true, nil
}
