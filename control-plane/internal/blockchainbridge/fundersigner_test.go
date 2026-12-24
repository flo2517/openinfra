package blockchainbridge

// fundsigner_test.go -- issue #312 (bridge-signer nonce contention).
//
// Two sections, one per obligation the fix carries:
//
//  1. A fake-chain behavior test (TestFundAccountFromDedicatedFunderKey...):
//     the funding path -- FundAccount, the very method `controlplane-admin
//     fund-account` drives, and both dev funding scripts call it through --
//     signing with a DEDICATED funder key, submitted concurrently with a
//     bridge-key submission against one chain. Each extrinsic must carry its
//     OWN account's finalized nonce and both must land: the two accounts'
//     nonce sequences advance independently, which is what removes the
//     contention at the root (before #312, both submitters signed with the
//     one bridge key, read the same finalized nonce, and the pool lost one
//     of the two -- the #311 live observation's "verification round 1:
//     1 account(s) short").
//
//  2. Drift checks (TestFunderSignerWiringMatchesTheDevStack) pinning the
//     wiring facts #312 rests on, read from the files that define them
//     (line scans, not parsers -- the specversion_drift_test.go idiom):
//     the chain spec's optional funder endowment, the Compose node's
//     funder-public.hex mount, generate-dev-certs.sh's funder keypair,
//     both funding scripts signing with the funder key (never the bridge
//     key -- the regression this issue exists to prevent), and the
//     funding script's chain-spec guard surviving the switch.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- the fake chain: dedicated funder key vs bridge key, concurrent ---------

// newPKCS8TestRegistrar builds a Registrar through NewRegistrarFromPKCS8File
// -- the exact construction path controlplane-admin's fund-account takes --
// from a freshly generated Ed25519 key staged as a PKCS#8 PEM file (the
// on-disk shape deployments/local/certs/*.pem carry).
func newPKCS8TestRegistrar(t *testing.T, rpc *RPCClient, name string) *Registrar {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate %s signing key: %v", name, err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal %s signing key: %v", name, err)
	}
	path := filepath.Join(t.TempDir(), name+"-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("stage %s key file: %v", name, err)
	}
	registrar, err := NewRegistrarFromPKCS8File(rpc, path)
	if err != nil {
		t.Fatalf("build %s registrar: %v", name, err)
	}
	return registrar
}

// extrinsicNonce decodes a signed extrinsic's nonce: signCall's layout is
// Compact(len) ++ version(1) signerType(1) account(32) sigType(1)
// signature(64) ++ era(2, MORTAL since ADR-046/#230) ++ Compact(nonce) ++
// Compact(tip) ++ call.
func extrinsicNonce(raw []byte) (uint64, bool) {
	_, offset, err := decodeCompactUint(raw)
	if err != nil {
		return 0, false
	}
	body := raw[offset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64
	if len(body) < fixedPrefix+2 {
		return 0, false
	}
	nonce, _, err := decodeCompactUint(body[fixedPrefix+2:])
	if err != nil {
		return 0, false
	}
	return nonce, true
}

// sealedBlockExtrinsics reads one sealed block's extrinsics under the
// chain's mutex (the test is the only sealer here, but the mock's own
// discipline is mutex-first reads).
func sealedBlockExtrinsics(t *testing.T, chain *mockChain, number uint64) [][]byte {
	t.Helper()
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if number >= uint64(len(chain.blocks)) {
		t.Fatalf("sealed block %d is beyond the chain's %d blocks", number, len(chain.blocks))
	}
	return chain.blocks[number].extrinsics
}

func accountNonce(t *testing.T, chain *mockChain, account [32]byte) uint32 {
	t.Helper()
	chain.mu.Lock()
	defer chain.mu.Unlock()
	return chain.nonces[account]
}

// TestFundAccountFromDedicatedFunderKeyKeepsNoncesIndependent is #312's
// behavioral proof: the funding transfer (FundAccount -- what both dev
// funding scripts submit through `controlplane-admin fund-account`) signs
// with its own funder key while the bridge key submits concurrently, and
// the two land in one block without touching each other's nonce sequence.
//
// The contention #311 observed live is exactly the shared-key version of
// this scenario: both submitters read the SAME account's finalized nonce
// (both 0 here), the pool loses one extrinsic, and the funding transfer
// never lands. With separate keys each submitter reads and advances its
// OWN account's nonce -- same nonce VALUE in the same block (both 0, then
// both 1), different accounts, both included. That the two extrinsics
// below carry the same nonce is the point: nonce sequences are per-account,
// so separate signers cannot collide.
func TestFundAccountFromDedicatedFunderKeyKeepsNoncesIndependent(t *testing.T) {
	chain := newMockChain(t)
	rpc, err := NewRPCClient(chain.url(), &http.Client{})
	if err != nil {
		t.Fatalf("configure RPC: %v", err)
	}
	funder := newPKCS8TestRegistrar(t, rpc, "funder")
	bridge := newPKCS8TestRegistrar(t, rpc, "bridge")
	if funder.account == bridge.account {
		t.Fatal("test setup: funder and bridge registrars share an account -- the test would prove nothing")
	}

	var dest, otherDest [32]byte
	copy(dest[:], bytes.Repeat([]byte{0xDD}, 32))
	copy(otherDest[:], bytes.Repeat([]byte{0xEE}, 32))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Two rounds, each submitting from both keys concurrently against the
	// same finalized head (no seal in between -- the race window #312
	// removes). Round 1 reads nonce 0 on both accounts, round 2 nonce 1.
	for round := uint64(0); round < 2; round++ {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			errs[0] = funder.FundAccount(ctx, dest, 1100)
		}()
		go func() {
			defer wg.Done()
			// The Control Plane's side of the same race: a direct
			// submission on the bridge key (SubmitDirect is the
			// plumbing the registrar's own methods build on; the
			// call itself is immaterial -- the mock executes none).
			errs[1] = bridge.SubmitDirect(ctx, encodeTransferAllowDeathCall(otherDest, 1))
		}()
		wg.Wait()
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d: concurrent submissions failed: funder=%v bridge=%v", round, errs[0], errs[1])
		}
		if pending := chain.pendingCount(); pending != 2 {
			t.Fatalf("round %d: expected both extrinsics queued in the pool, found %d", round, pending)
		}

		number := chain.seal()
		extrinsics := sealedBlockExtrinsics(t, chain, number)
		if len(extrinsics) != 2 {
			t.Fatalf("round %d: sealed block carries %d extrinsics, want both submissions to land side by side", round, len(extrinsics))
		}
		signers := map[[32]byte]bool{}
		for _, raw := range extrinsics {
			signer, ok := extrinsicSigner(raw)
			if !ok {
				t.Fatalf("round %d: sealed extrinsic has no readable signer", round)
			}
			signers[signer] = true
			nonce, ok := extrinsicNonce(raw)
			if !ok {
				t.Fatalf("round %d: sealed extrinsic has no readable nonce", round)
			}
			if nonce != round {
				t.Errorf("round %d: sealed extrinsic carries nonce %d, want the account's own finalized nonce %d", round, nonce, round)
			}
		}
		if len(signers) != 2 || !signers[funder.account] || !signers[bridge.account] {
			t.Fatalf("round %d: sealed block's signers are %v, want exactly the funder and the bridge account", round, signers)
		}
		if got := accountNonce(t, chain, funder.account); got != uint32(round+1) {
			t.Errorf("round %d: funder account's nonce advanced to %d, want %d", round, got, round+1)
		}
		if got := accountNonce(t, chain, bridge.account); got != uint32(round+1) {
			t.Errorf("round %d: bridge account's nonce advanced to %d, want %d", round, got, round+1)
		}
	}
}

// --- the dev-stack wiring facts #312 rests on (drift tests) ------------------

// Every file the compose node builds its genesis from must reach the Agent's
// spec export too: a spec missing one has another genesis hash, and the Agent's
// light client then finds no peer.
func TestAgentChainSpecExportTakesTheComposeGenesisFiles(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	compose, err := os.ReadFile(filepath.Join(repoRoot, "deployments", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	export, err := os.ReadFile(filepath.Join(repoRoot, "deployments", "scripts", "export-agent-chain-spec.sh"))
	if err != nil {
		t.Fatalf("read export-agent-chain-spec.sh: %v", err)
	}
	names := regexp.MustCompile(`(?m)^\s+(OPENINFRA_DEV_[A-Z_]+_FILE):`).FindAllStringSubmatch(string(compose), -1)
	if len(names) < 3 {
		t.Fatalf("found %d genesis files in docker-compose.yml, expected the sudo, funder and governance ones", len(names))
	}
	for _, name := range names {
		if !strings.Contains(string(export), "docker_env+=(-e "+name[1]+"=") &&
			!strings.Contains(string(export), "docker_env=(-e "+name[1]+"=") {
			t.Errorf("docker-compose.yml gives the node %s, the spec export does not pass it on", name[1])
		}
	}
}

func TestFunderSignerWiringMatchesTheDevStack(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")

	// blockchain/node/src/chain_spec.rs: the funder endowment is read
	// from OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE (optional -- unset keeps
	// the bridge-only genesis) and consumed by the balances patch.
	chainSpec, err := os.ReadFile(filepath.Join(repoRoot, "blockchain", "node", "src", "chain_spec.rs"))
	if err != nil {
		t.Fatalf("read chain_spec source: %v", err)
	}
	if !strings.Contains(string(chainSpec), "OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE") {
		t.Error("chain_spec.rs no longer reads OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE -- the dev genesis no longer endows a dedicated funder account; the funding scripts would sign with a key nothing endowed (issue #312); re-verify")
	}
	if !strings.Contains(string(chainSpec), `"balances": { "balances": balance_endowments }`) {
		t.Error(`chain_spec.rs's balances patch no longer consumes balance_endowments -- the funder endowment (and/or the bridge endowment) changed shape; re-verify`)
	}

	// deployments/docker-compose.yml: the dev stack's node mounts the
	// funder's public half for the chain spec to endow.
	compose, err := os.ReadFile(filepath.Join(repoRoot, "deployments", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	if !strings.Contains(string(compose), "OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE: /run/openinfra-chain/funder-public.hex") {
		t.Error("docker-compose.yml no longer feeds the node the funder's public half (OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE) -- a freshly built dev stack would not endow the funder the funding scripts sign with (issue #312); re-verify")
	}

	// deployments/scripts/generate-dev-certs.sh: the funder keypair is
	// generated next to the bridge key and its public half copied into
	// the chain dir the node mounts.
	generateCerts, err := os.ReadFile(filepath.Join(repoRoot, "deployments", "scripts", "generate-dev-certs.sh"))
	if err != nil {
		t.Fatalf("read generate-dev-certs.sh: %v", err)
	}
	if !strings.Contains(string(generateCerts), `"$cert_dir/funder-key.pem"`) || !strings.Contains(string(generateCerts), `"$chain_dir/funder-public.hex"`) {
		t.Error("generate-dev-certs.sh no longer generates the funder keypair (funder-key.pem) or copies its public half into the chain dir -- the dev stack would have no funder key to sign with (issue #312); re-verify")
	}

	// A new funder per chain is what gives each dev chain its own genesis hash.
	// The default stack (port offset 0) removes it; an offset stack shares the
	// default stack's certificates and keeps the funder (#1303), so the removal
	// must stay behind that guard.
	makefile, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	if !strings.Contains(string(makefile), "rm -f deployments/local/certs/funder-key.pem deployments/local/certs/funder-public.hex") {
		t.Error("make dev-clean keeps the funder key: the next chain would have the same genesis hash as the one it wiped")
	}
	if !strings.Contains(string(makefile), `if [ "$(OPENINFRA_PORT_OFFSET)" = "0" ]; then \`) {
		t.Error("make dev-clean removes the funder key on an offset stack too, but an offset stack shares the default stack's funder")
	}

	// Both funding scripts sign every fund-account submission with the
	// funder key -- never the bridge key. Every SUBSTRATE_SIGNER_KEY_FILE
	// occurrence in each script must reference $funder_key: that is the
	// regression this issue exists to prevent (funding racing the Control
	// Plane's bridge-key submissions on one nonce sequence).
	for _, script := range []struct {
		relPath string
		name    string
	}{
		{filepath.Join("deployments", "scripts", "fund-dev-providers.sh"), "fund-dev-providers.sh"},
		{filepath.Join("deployments", "scripts", "bootstrap-network-validators.sh"), "bootstrap-network-validators.sh"},
	} {
		contents, err := os.ReadFile(filepath.Join(repoRoot, script.relPath))
		if err != nil {
			t.Fatalf("read %s: %v", script.name, err)
		}
		lines := strings.Split(string(contents), "\n")
		used := 0
		for _, line := range lines {
			// Only real assignments count (SUBSTRATE_SIGNER_KEY_FILE="...");
			// prose comments mention the variable name without assigning it.
			if !strings.Contains(line, "SUBSTRATE_SIGNER_KEY_FILE=") {
				continue
			}
			used++
			if !strings.Contains(line, `SUBSTRATE_SIGNER_KEY_FILE="$funder_key"`) {
				t.Errorf("%s: a SUBSTRATE_SIGNER_KEY_FILE assignment no longer signs with $funder_key (issue #312's dedicated funding signer): %q", script.name, strings.TrimSpace(line))
			}
		}
		if used == 0 {
			t.Errorf("%s: no SUBSTRATE_SIGNER_KEY_FILE assignment found at all -- the funding path changed shape; re-verify", script.name)
		}
		if !strings.Contains(string(contents), `funder_key="$repo_root/deployments/local/certs/funder-key.pem"`) {
			t.Errorf("%s: no funder_key definition pointing at deployments/local/certs/funder-key.pem -- the dedicated funding signer is gone; re-verify", script.name)
		}
	}

	// fund-dev-providers.sh's chain-spec guard (required test 7) survives
	// the signer switch: the two dev specs' names are still checked
	// against system_chain before any funds move.
	fundScript, err := os.ReadFile(filepath.Join(repoRoot, "deployments", "scripts", "fund-dev-providers.sh"))
	if err != nil {
		t.Fatalf("read fund-dev-providers.sh: %v", err)
	}
	if !strings.Contains(string(fundScript), `dev_chain_names=("OpenInfra Development" "OpenInfra Local Testnet")`) {
		t.Error("fund-dev-providers.sh's dev_chain_names no longer lists both dev specs' names -- the chain-spec guard (Amendment 1 required test 7) changed; re-verify")
	}
	if !strings.Contains(string(fundScript), "system_chain") {
		t.Error("fund-dev-providers.sh no longer reads system_chain -- the chain-spec guard's live signal is gone; re-verify")
	}
}
