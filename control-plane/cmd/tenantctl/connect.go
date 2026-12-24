package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantclient"
)

// The user and database the Agent's database block carries (control-plane/pkg/tenantclient/spec.go).
const (
	databaseUser = "tenant"
	databaseName = "app"
	// The secret names a connecting container reads (ADR-051 mount), written by --database-connect-dir.
	connectionSecretName = "db-connection"
	pinSecretName        = "db-pin"
	passwordSecretName   = "db-password"
)

const connectUsage = `usage: tenantctl database connect --dir <database-directory> [--lease <n> --chain <json-rpc> --account <hex32>] [--address <private-ipv4>] [--show-password]`

// runConnect prints the connection string of a managed database. Its address is the slot's overlay address on
// the network the database's lease joined (ADR-065 §5): --lease finds the slot on the chain, with --account to
// check that the lease is the tenant's own. --address overrides it. The password is printed only with
// --show-password. Containers that were given the old string are listed, with the command that updates them.
func runConnect(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("tenantctl database connect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "", "the database's directory, written by `tenantctl database create`")
	lease := flags.Uint64("lease", 0, "the database's lease: its slot on the network gives the private address")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint (with --lease)")
	accountHex := flags.String("account", "", "the tenant's account in hex (with --lease): the lease must be this account's")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (as for mesh status)")
	address := flags.String("address", "", "the database's private address, instead of the chain's (an override)")
	showPassword := flags.Bool("show-password", false, "also print the password (never printed otherwise)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		fmt.Fprintln(stderr, connectUsage)
		return errors.New("--dir is required")
	}
	chainAddress := ""
	if *lease != 0 {
		derived, err := addressOfLease(*lease, *chainRPC, *accountHex, *trustRPC)
		if err != nil {
			return err
		}
		chainAddress = derived
	}
	chosen := *address
	if chosen == "" {
		chosen = chainAddress
	}
	if chosen == "" {
		fmt.Fprintln(stderr, connectUsage)
		return errors.New("give --lease (with --chain and --account) or --address")
	}
	if chainAddress != "" && *address != "" && *address != chainAddress {
		fmt.Fprintf(stderr, "warning: --address %s overrides the chain's %s\n", *address, chainAddress)
	}
	line, password, err := connectionLine(*dir, chosen)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, line)
	if *showPassword {
		fmt.Fprintf(stdout, "password: %s\n", password)
	}
	return reportMovedContainers(*dir, chosen, line, stdout)
}

// addressOfLease reads the lease's mesh membership from finalized state and returns its overlay address. The
// lease must be the account's own and must hold a slot on a network. Reading needs no key: a zero seed stands in.
func addressOfLease(lease uint64, chainRPC, accountHex string, trustRPC bool) (string, error) {
	if chainRPC == "" || accountHex == "" {
		return "", errors.New("--lease needs --chain and --account")
	}
	var account [32]byte
	if err := parseHex32(accountHex, &account); err != nil {
		return "", fmt.Errorf("--account %w", err)
	}
	endpoints, err := tenantclient.ParseEndpoints(chainRPC)
	if err != nil {
		return "", fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, trustRPC, os.Stderr); err != nil {
		return "", err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, make([]byte, tenantkeystore.SeedLen), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	membership, found, err := client.MeshMembership(ctx, lease)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("lease %d holds no slot on a network in finalized state", lease)
	}
	if membership.Consumer != account {
		return "", fmt.Errorf("lease %d is not this account's", lease)
	}
	return overlayAddress(int(membership.Slot)), nil
}

// connectedLeasesFile records the customer containers given this database's string: one line per lease, with
// the address that container's string carries.
const connectedLeasesFile = "connected-leases.txt"

// recordConnectedLease is called by submit after a customer container's lease exists.
func recordConnectedLease(dir string, lease uint64, address string) error {
	f, err := os.OpenFile(filepath.Join(dir, connectedLeasesFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%d %s\n", lease, address)
	return err
}

// reportMovedContainers lists the customer containers whose string names another address than the database's
// current one: after a move, they still hold the old string. Each gets the command that updates its secret. The
// list is what this directory was submitted with; the tool does not check that those containers still run.
func reportMovedContainers(dir, current, line string, out io.Writer) error {
	f, err := os.Open(filepath.Join(dir, connectedLeasesFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		lease, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || fields[1] == current {
			continue
		}
		valueFile := filepath.Join(dir, fmt.Sprintf("connection-%d.txt", lease))
		// The new string, without the password, in a file the update command reads (0600).
		if err := os.WriteFile(valueFile, []byte(line+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(out, "moved: lease %d still holds the string for %s. Its secret db-connection needs the new string:\n", lease, fields[1])
		fmt.Fprintf(out, "  tenantctl secret-update --wallet <seed> --tsi-seed <file> --chain <json-rpc> --mailbox <url> --lease-id %d --secret-name db-connection --value-file %s --version <n> --not-after <block>\n",
			lease, valueFile)
	}
	return scanner.Err()
}

// connectionLine builds the string from the directory: the name the server certificate carries, the
// address, and the root certificate the tenant keeps there. It returns the password separately.
func connectionLine(dir, address string) (string, string, error) {
	serverCert, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		return "", "", fmt.Errorf("the server certificate: %w", err)
	}
	name, err := tenantdbkeys.CertificateName(serverCert)
	if err != nil {
		return "", "", err
	}
	password, err := tenantdbkeys.ReadPassword(dir)
	if err != nil {
		return "", "", err
	}
	root := filepath.Join(dir, "root.pem")
	return tenantdbkeys.ConnectionString(databaseUser, name, address, databaseName, root), password, nil
}

// connectionSecrets are the three secrets of a connecting container, read from a database directory: the
// connection string without the password, the pin, and the password. They go to the Agent sealed in the
// spec, like any --secret (ADR-051 §3), so the chain and the provider's disk never see them in clear.
func connectionSecrets(dir, address string) ([]tenantsecrets.Secret, error) {
	line, password, err := connectionLine(dir, address)
	if err != nil {
		return nil, err
	}
	pin, err := os.ReadFile(filepath.Join(dir, tenantdbkeys.PinFile))
	if err != nil {
		return nil, fmt.Errorf("the pin: %w", err)
	}
	return []tenantsecrets.Secret{
		{Name: connectionSecretName, Value: []byte(line)},
		{Name: pinSecretName, Value: pin},
		{Name: passwordSecretName, Value: []byte(password)},
	}, nil
}
