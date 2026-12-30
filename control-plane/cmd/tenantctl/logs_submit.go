package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/networkvalidator"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// logsSwitchVar turns the tenant's logs on for submit. It stays off until the log reader's checks are
// merged: the setting is read here, so `submit --logs` is refused by default and before any payment.
const logsSwitchVar = "OPENINFRA_TENANT_LOGS_ENABLED"

// logsRefusal refuses `submit --logs` while the switch is not set to true. It changes nothing: the refusal
// comes before the scheduling, so no lease is paid for.
func logsRefusal(logs bool, switchValue string) error {
	if !logs {
		return nil
	}
	if switchValue == "true" {
		return nil
	}
	return errors.New("--logs is refused: the tenant's logs are switched off until the log reader's checks are merged (set " + logsSwitchVar + "=true only for a test stack)")
}

// logsMailboxCheck refuses a mailbox list that the grant after placement could not use, before anything is paid.
// Plain http is accepted only with the development switch.
func logsMailboxCheck(mailboxes string, allowHTTP bool) error {
	if strings.TrimSpace(mailboxes) == "" {
		return errors.New("--logs needs --mailboxes: the log grant is put there after placement")
	}
	for index, item := range strings.Split(mailboxes, ",") {
		item = strings.TrimSpace(item)
		if strings.HasPrefix(item, "http://") && !allowHTTP {
			return fmt.Errorf("--mailboxes entry %d: a mailbox is https://; --allow-http-mailboxes is for development only (refused before paying)", index+1)
		}
		if _, err := networkvalidator.ParseMailbox(item, allowHTTP); err != nil {
			return fmt.Errorf("--mailboxes entry %d: %w (refused before paying)", index+1, err)
		}
	}
	return nil
}

// logsGrantPreflight runs every check of the log grant that needs no chain answer and no payment: the chain's
// trust, the mailboxes (with their certificates for https), the storage key and its grant key, and a place to
// save the copy. A failure here refuses the submit before it pays. It returns the log key's public key, which the
// caller compares with the wallet's (checkLogKeyIsTheWallet).
func logsGrantPreflight(chain string, trustRPC bool, mailboxes, mailboxCA string, allowHTTP bool,
	key, copyPath string, warn io.Writer) (ed25519.PublicKey, error) {
	endpoints, err := tenantclient.ParseEndpoints(chain)
	if err != nil {
		return nil, fmt.Errorf("--chain: %w (refused before paying)", err)
	}
	if err := checkChainTrust(endpoints, trustRPC, warn); err != nil {
		return nil, fmt.Errorf("%w (refused before paying)", err)
	}
	boxes, err := tenantMailboxes(objectFlags{mailboxes: mailboxes, mailboxCA: mailboxCA, allowHTTP: allowHTTP})
	if err != nil {
		return nil, fmt.Errorf("%w (refused before paying)", err)
	}
	// A mailbox without the log-grant route would take the envelope and refuse the grant after payment.
	for _, box := range boxes {
		if err := probeLogGrantRoute(box); err != nil {
			return nil, fmt.Errorf("%w (refused before paying)", err)
		}
	}
	storageSeed, err := loadWalletSeed(key)
	if err != nil {
		return nil, fmt.Errorf("--log-key: %w (refused before paying)", err)
	}
	defer zeroBytes(storageSeed)
	mldsaSeed, err := compositesig.ReadSeedFile(grantSeedPath(key))
	if err != nil {
		return nil, fmt.Errorf("%s: run `tenantctl object grant-key --key %s` first (refused before paying): %w", grantSeedPath(key), key, err)
	}
	storageKey := ed25519.NewKeyFromSeed(storageSeed)
	if _, err := tenantobjects.NewGrantKey(storageKey, mldsaSeed); err != nil {
		return nil, fmt.Errorf("--log-key: the grant key is not valid (refused before paying): %w", err)
	}
	if _, statErr := os.Stat(copyPath); statErr == nil {
		// A copy that parses belongs to an earlier lease, and this submit would overwrite it: refuse it now.
		if _, _, err := readGrantCopy(copyPath); err != nil {
			return nil, fmt.Errorf("the grant copy %s is damaged (refused before paying): %w", copyPath, err)
		}
		return nil, fmt.Errorf("the grant copy %s already exists and would be overwritten (refused before paying): choose another --log-copy path", copyPath)
	}
	dir := filepath.Dir(copyPath)
	probe, err := os.CreateTemp(dir, ".preflight-*")
	if err != nil {
		return nil, fmt.Errorf("the grant copy cannot be saved in %s (refused before paying): %w", dir, err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return storageKey.Public().(ed25519.PublicKey), nil
}

// checkLogKeyIsTheWallet refuses a log key that is not the wallet's own. The Agent writes logs only under a grant
// signed by the lease's consumer: with another key the lease would be paid and its logs never written.
func checkLogKeyIsTheWallet(logKey, wallet ed25519.PublicKey) error {
	if !wallet.Equal(logKey) {
		return errors.New("the log key is not the wallet's key: the Agent takes a log grant only from the key in force of the account that holds the lease, so give the wallet's own seed file (and run `tenantctl object grant-key --key <wallet seed file>` once)")
	}
	return nil
}

// preflightCopyPath is where the copy will be saved: the given path, or the folder the command runs from.
func preflightCopyPath(copyPath string) string {
	if copyPath != "" {
		return copyPath
	}
	return "logs-grant.json"
}
