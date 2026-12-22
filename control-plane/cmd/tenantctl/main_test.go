package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	tenantkeystore "github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/internal/walletlogin"
	"github.com/openinfra/network/pkg/tenantclient"
)

// The #319 gate: `submit` refuses a non-UUID --workload-id before the
// wallet is read and anything is dialled. The tests below point --wallet at
// a file that does not exist and --chain at an unroutable endpoint: if the
// UUID gate did not run first (or ran out of order), the failure would be
// the wallet read's or a connection error's -- never the named UUID one.
func submitArgs(workloadID string) []string {
	args := []string{
		"submit",
		"--wallet", "/nonexistent/tenant-seed",
		"--chain", "http://127.0.0.1:1",
		"--mailboxes", "http://127.0.0.1:1",
		"--image", "docker.io/library/busybox@sha256:" + strings.Repeat("1", 64),
		"--cpu-millicores", "500",
		"--ram-mb", "128",
		"--storage-gb", "1",
		"--duration-blocks", "5000",
	}
	if workloadID != "" {
		args = append(args, "--workload-id", workloadID)
	}
	return args
}

func TestRunRefusesANonUUIDWorkloadID(t *testing.T) {
	// #281's fresh-stack id: human-readable, never a UUID.
	err := run(submitArgs("e2e-70-row1"))
	if !errors.Is(err, tenantclient.ErrWorkloadIDNotUUID) {
		t.Fatalf("a non-UUID --workload-id must refuse with ErrWorkloadIDNotUUID before the wallet read and any dial, got: %v", err)
	}
	if !strings.Contains(err.Error(), "e2e-70-row1") {
		t.Fatalf("the refusal must name the value it got: %v", err)
	}
}

func TestRunAcceptsAUUIDWorkloadID(t *testing.T) {
	// The success side of the gate: a UUID --workload-id passes it and the
	// flow proceeds to its next step (here: reading the wallet seed, which
	// the test points at a missing file -- that error proves the gate
	// passed and the order held).
	err := run(submitArgs("67e55044-10b1-426f-9247-bb680e5fe0c8"))
	if errors.Is(err, tenantclient.ErrWorkloadIDNotUUID) {
		t.Fatalf("a valid UUID --workload-id must pass the gate: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "read the wallet seed") {
		t.Fatalf("after the gate the flow must proceed to the wallet read, got: %v", err)
	}
}

func TestRunDefaultsAnEmptyWorkloadID(t *testing.T) {
	// An EMPTY --workload-id is not a refusal: it means "generate a random
	// uuid-v4-shaped id" (newWorkloadID satisfies the contract by
	// construction), so the flow proceeds past the gate to the wallet read.
	err := run(submitArgs(""))
	if errors.Is(err, tenantclient.ErrWorkloadIDNotUUID) {
		t.Fatalf("an empty --workload-id must default, not refuse: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "read the wallet seed") {
		t.Fatalf("after defaulting the id the flow must proceed to the wallet read, got: %v", err)
	}
}

// ADR-014 Amendment 1: login-sign produces exactly what the server's
// walletlogin.Login verifies, for the account `tenantctl account` prints.
func TestLoginSignProducesASignatureTheServerVerifies(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	wallet := filepath.Join(t.TempDir(), "seed")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0xab}, 32)

	var out bytes.Buffer
	if err := runLoginSign([]string{"--wallet", wallet, "--nonce", hex.EncodeToString(nonce)}, &out); err != nil {
		t.Fatalf("login-sign: %v", err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		key, value, _ := strings.Cut(line, ": ")
		fields[key] = value
	}
	account, err := hex.DecodeString(fields["account"])
	if err != nil || len(account) != 32 {
		t.Fatalf("account = %q, want 64 hex chars", fields["account"])
	}
	signature, err := hex.DecodeString(fields["signature"])
	if err != nil {
		t.Fatalf("signature is not hex: %v", err)
	}
	var key [32]byte
	copy(key[:], account)
	if !walletlogin.VerifySignature(walletlogin.SchemeEd25519, key, walletlogin.LoginMessage(nonce), signature) {
		t.Fatal("the server's verification refused login-sign's signature")
	}
	want, _ := tenantclient.AccountFromSeed(seed)
	if hex.EncodeToString(want[:]) != fields["account"] {
		t.Fatalf("login-sign account %s differs from tenantctl account %x", fields["account"], want)
	}
}

func TestLoginSignRefusesMissingOrMalformedInput(t *testing.T) {
	var out bytes.Buffer
	for name, args := range map[string][]string{
		"no wallet":    {"--nonce", "ab"},
		"no nonce":     {"--wallet", "/nonexistent"},
		"non-hex":      {"--wallet", "/nonexistent", "--nonce", "zz"},
		"missing seed": {"--wallet", "/nonexistent", "--nonce", "ab"},
	} {
		if err := runLoginSign(args, &out); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("a refused login-sign printed %q", out.String())
	}
}

// T1 through the flag itself: a loose-mode or wrong-size --tsi-seed file is
// refused at the read, after the wallet read and before any dial.
func TestRunTSISeedFlagRefusesALooseOrShortSeedFile(t *testing.T) {
	dir := t.TempDir()
	wallet := filepath.Join(dir, "tenant.key")
	if err := os.WriteFile(wallet, make([]byte, tenantkeystore.SeedLen), 0o600); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "tsi.seed")
	if err := os.WriteFile(loose, make([]byte, compositesig.SeedSize), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	args := append(submitArgs("67e55044-10b1-426f-9247-bb680e5fe0c8"), "--tsi-seed", loose)
	args[2] = wallet
	err := run(args)
	if err == nil || !strings.Contains(err.Error(), "read --tsi-seed") {
		t.Fatalf("a group-readable --tsi-seed must be refused at the read, got: %v", err)
	}
	short := filepath.Join(dir, "short.seed")
	if err := os.WriteFile(short, make([]byte, compositesig.MLDSASeedSize), 0o600); err != nil {
		t.Fatal(err)
	}
	args[len(args)-1] = short
	err = run(args)
	if err == nil || !strings.Contains(err.Error(), "read --tsi-seed") {
		t.Fatalf("a 32-byte --tsi-seed must be refused at the read, got: %v", err)
	}
}

// T1 success side: a 0600 64-byte seed passes the TSI step and the flow goes on.
func TestRunTSISeedFlagAcceptsA0600CompositeSeed(t *testing.T) {
	dir := t.TempDir()
	wallet := filepath.Join(dir, "tenant.key")
	if err := os.WriteFile(wallet, make([]byte, tenantkeystore.SeedLen), 0o600); err != nil {
		t.Fatal(err)
	}
	tsi := filepath.Join(dir, "tsi.seed")
	seed := make([]byte, compositesig.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 3)
	}
	if err := os.WriteFile(tsi, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	args := append(submitArgs("67e55044-10b1-426f-9247-bb680e5fe0c8"), "--tsi-seed", tsi)
	args[2] = wallet
	err := run(args)
	if err != nil && strings.Contains(err.Error(), "tsi-seed") {
		t.Fatalf("a valid 0600 composite seed must pass the TSI step: %v", err)
	}
}

// Every subcommand the usage text documents must be reachable from run(). A
// command written and left unreachable is reported here, not in an E2E suite.
func TestRunReachesEveryDocumentedSubcommand(t *testing.T) {
	for _, name := range []string{
		"account", "login-sign", "secrets", "object", "s3", "put-envelope", "status",
		"stop", "keystore", "queue", "snapshot", "submit",
	} {
		err := run([]string{name})
		if err != nil && strings.Contains(err.Error(), "unknown subcommand") {
			t.Errorf("tenantctl %s is documented but run() does not dispatch it: %v", name, err)
		}
	}
}

func TestRunSnapshotIsDispatchedAndUnknownSnapshotCommandsAreRefused(t *testing.T) {
	err := run([]string{"snapshot", "nope"})
	if err == nil || !strings.Contains(err.Error(), "unknown `snapshot` command") {
		t.Fatalf("snapshot dispatch: got %v", err)
	}
	if err := run([]string{"snapshot", "keygen"}); err == nil || strings.Contains(err.Error(), "unknown subcommand") {
		t.Fatalf("snapshot keygen was not reached: %v", err)
	}
}

func TestRunRefusesATagImage(t *testing.T) {
	args := submitArgs("67e55044-10b1-426f-9247-bb680e5fe0c8")
	for i, arg := range args {
		if arg == "--image" {
			args[i+1] = "docker.io/library/busybox:1.36"
		}
	}
	err := run(args)
	if err == nil || !strings.Contains(err.Error(), "pinned as name@sha256") {
		t.Fatalf("a tag-only --image must be refused before the wallet read, got: %v", err)
	}
}
