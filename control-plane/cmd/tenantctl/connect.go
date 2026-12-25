package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

// The lease states after Active (pallet-lease; tenantclient names Created, Active and Completed).
const (
	leaseStateExpired  = 3
	leaseStateDisputed = 4
)

// connectMaxSlots is the number of slots a mesh network has (ADR-065 §5).
const connectMaxSlots = 16

// The user and database the Agent's database block carries (control-plane/pkg/tenantclient/spec.go).
const (
	databaseUser = "tenant"
	databaseName = "app"
	// The secret names a connecting container reads (ADR-051 mount), written by --database-connect-dir.
	connectionSecretName = "db-connection"
	pinSecretName        = "db-pin"
	passwordSecretName   = "db-password"
	rootSecretName       = "db-root"
	// The path the Agent mounts the db-root secret at in a customer's container (ADR-051 §3).
	containerRootPath = "/run/openinfra/secrets/" + rootSecretName
)

const connectUsage = `usage: tenantctl database connect --dir <database-directory> [--lease <n> --chain <json-rpc> --account <hex32>] [--address <private-ipv4>] [--show-password] [--updated <lease>]
The string uses hostaddr, which needs a libpq built with OpenSSL 3.5 or later; other drivers refuse it, and that refusal must not be answered by lowering sslmode.`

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
	updated := flags.Uint64("updated", 0, "confirm that a lease's container now holds the current string (after its secret-update)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		fmt.Fprintln(stderr, connectUsage)
		return errors.New("--dir is required")
	}
	if *updated != 0 {
		return confirmUpdate(*dir, *updated, stdout)
	}
	var report movedReport
	chainAddress := ""
	if *lease != 0 {
		if *chainRPC == "" || *accountHex == "" {
			return errors.New("--lease needs --chain and --account")
		}
		var account [32]byte
		if err := parseHex32(*accountHex, &account); err != nil {
			return fmt.Errorf("--account %w", err)
		}
		client, err := connectClient(*chainRPC, *trustRPC)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		derived, head, err := addressOfLease(ctx, client, *lease, account)
		if err != nil {
			return err
		}
		chainAddress = derived
		report.chainURL = *chainRPC
		report.notAfter = head + secretUpdateMaxWindowBlocks
		report.over = func(leaseID uint64) bool {
			// A lease that cannot be read is listed: the chain did not say it is over.
			over, err := leaseIsOver(ctx, client, leaseID)
			return err == nil && over
		}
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
	if err := os.WriteFile(filepath.Join(*dir, currentAddressFile), []byte(chosen+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Fprintln(stdout, line)
	if *showPassword {
		fmt.Fprintf(stdout, "password: %s\n", password)
	}
	// The file a container's secret is updated from holds the form the container uses: its root certificate is
	// the mounted secret, not the tenant's local file (DP98).
	containerForm, _, err := connectionLineFor(*dir, chosen, containerRootPath)
	if err != nil {
		return err
	}
	report.dir = *dir
	report.current = chosen
	report.line = containerForm
	report.version = uint64(time.Now().Unix())
	return reportMovedContainers(report, stdout)
}

// connectClient opens the chain client for a --lease lookup. Reads need no key, so a zero seed stands in.
func connectClient(chainRPC string, trustRPC bool) (*tenantclient.Client, error) {
	endpoints, err := tenantclient.ParseEndpoints(chainRPC)
	if err != nil {
		return nil, fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, trustRPC, os.Stderr); err != nil {
		return nil, err
	}
	return tenantclient.NewFailoverClient(endpoints, make([]byte, tenantkeystore.SeedLen), &http.Client{Timeout: 15 * time.Second})
}

// addressOfLease reads the lease's mesh membership at the finalized head and returns its overlay address and that
// head's number. The lease must be the account's own and must hold a valid slot on a network.
func addressOfLease(ctx context.Context, client *tenantclient.Client, lease uint64, account [32]byte) (string, uint64, error) {
	headHash, err := client.FinalizedHead(ctx)
	if err != nil {
		return "", 0, fmt.Errorf("read the finalized head: %w", err)
	}
	head, err := finalizedHeadNumberAt(ctx, client, headHash)
	if err != nil {
		return "", 0, err
	}
	membership, found, err := client.MeshMembership(ctx, lease)
	if err != nil {
		return "", 0, err
	}
	if !found {
		return "", 0, fmt.Errorf("lease %d is not in any network in finalized state", lease)
	}
	if membership.Consumer != account {
		return "", 0, fmt.Errorf("lease %d is not this account's", lease)
	}
	if membership.Slot >= connectMaxSlots {
		return "", 0, fmt.Errorf("lease %d has no valid slot (slot %d)", lease, membership.Slot)
	}
	return overlayAddress(int(membership.Slot)), head, nil
}

// leaseIsOver reports whether the chain says a lease has ended: not active, past its end, or gone.
func leaseIsOver(ctx context.Context, client *tenantclient.Client, lease uint64) (bool, error) {
	headHash, err := client.FinalizedHead(ctx)
	if err != nil {
		return false, err
	}
	head, err := finalizedHeadNumberAt(ctx, client, headHash)
	if err != nil {
		return false, err
	}
	record, found, err := client.LeaseAt(ctx, lease, headHash)
	if err != nil {
		return false, err
	}
	// Over: gone, past its end, or completed, expired or disputed. A lease still Created or Active is not over.
	if !found {
		return true, nil
	}
	ended := record.State == tenantclient.LeaseStateCompleted || record.State == leaseStateExpired || record.State == leaseStateDisputed
	return ended || uint64(record.End) <= head, nil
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

// movedReport is what a database connect needs to name the containers a move left behind.
type movedReport struct {
	dir, current, line string
	version            uint64 // the update's version: later than any the tool has issued (a Unix time)
	notAfter           uint64 // 0 when no chain was read
	chainURL           string // empty when no chain was read
	over               func(lease uint64) bool
}

// reportMovedContainers lists the customer containers whose string names another address than the database's
// current one, and whose lease the chain does not say is over. Each gets the command that updates its secret. The
// list is what the directory was submitted with, so it is only as current as the chain check.
func reportMovedContainers(r movedReport, out io.Writer) error {
	f, err := os.Open(filepath.Join(r.dir, connectedLeasesFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	chain := r.chainURL
	if chain == "" {
		chain = "<json-rpc>"
	}
	notAfter := "<block>"
	if r.notAfter != 0 {
		notAfter = strconv.FormatUint(r.notAfter, 10)
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		lease, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || fields[1] == r.current {
			continue
		}
		if r.over != nil && r.over(lease) {
			continue
		}
		valueFile := filepath.Join(r.dir, fmt.Sprintf("connection-%d.txt", lease))
		// The new string, without the password, in a file the update command reads (0600).
		if err := os.WriteFile(valueFile, []byte(r.line+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(out, "moved: lease %d still holds the string for %s. Its secret db-connection needs the new string:\n", lease, fields[1])
		fmt.Fprintf(out, "  tenantctl secret-update --wallet <seed> --tsi-seed <file> --chain %s --mailbox <url> --lease-id %d --secret-name db-connection --value-file %s --version %d --not-after %s\n",
			chain, lease, valueFile, r.version, notAfter)
	}
	if r.over == nil {
		fmt.Fprintln(out, "note: lease states were not checked (give --chain to leave out ended leases)")
	}
	return scanner.Err()
}

// connectionLine builds the string for printing: the root certificate is the tenant's local file.
func connectionLine(dir, address string) (string, string, error) {
	return connectionLineFor(dir, address, filepath.Join(dir, "root.pem"))
}

// connectionLineFor builds the string from the directory: the name the server certificate carries, the
// address, and the root certificate at rootPath. It returns the password separately.
func connectionLineFor(dir, address, rootPath string) (string, string, error) {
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
	line := tenantdbkeys.ConnectionString(databaseUser, name, address, databaseName, rootPath)
	if err := tenantdbkeys.CheckConnectionString(line); err != nil {
		return "", "", err
	}
	return line, password, nil
}

// confirmUpdate records that a lease's container holds the current string, after its secret was updated: the
// container is no longer listed. The record keeps the address it now holds.
func confirmUpdate(dir string, lease uint64, out io.Writer) error {
	path := filepath.Join(dir, connectedLeasesFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("no connected leases are recorded in %s: %w", dir, err)
	}
	// The address is the one in the string this lease was given, not the last one connected in the directory.
	current, err := addressOfConnectionFile(dir, lease)
	if err != nil {
		return err
	}
	var kept []string
	found := false
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == strconv.FormatUint(lease, 10) {
			found = true
			kept = append(kept, fmt.Sprintf("%d %s", lease, current))
			continue
		}
		kept = append(kept, line)
	}
	if !found {
		return fmt.Errorf("lease %d is not recorded in %s", lease, dir)
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, fmt.Sprintf("connection-%d.txt", lease)))
	fmt.Fprintf(out, "lease %d is recorded as holding the current string\n", lease)
	return nil
}

// addressOfConnectionFile reads the address out of the string written for lease (connection-<lease>.txt).
func addressOfConnectionFile(dir string, lease uint64) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("connection-%d.txt", lease)))
	if err != nil {
		return "", fmt.Errorf("lease %d has no string waiting for an update: %w", lease, err)
	}
	u, err := url.Parse(strings.TrimSpace(string(data)))
	if err != nil {
		return "", fmt.Errorf("lease %d: the string does not parse: %w", lease, err)
	}
	address := u.Query().Get("hostaddr")
	if address == "" {
		return "", fmt.Errorf("lease %d: the string names no address", lease)
	}
	return address, nil
}

// currentAddress is the address the directory's database was last connected with: the one in the last
// --lease or --address run, kept in a file by runConnect.
func currentAddress(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, currentAddressFile))
	if err != nil {
		return "", fmt.Errorf("the database's current address is not recorded: run database connect first: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// currentAddressFile holds the address the last database connect printed (0600).
const currentAddressFile = "current-address.txt"

// connectionSecrets are the four secrets of a connecting container, read from a database directory: the
// connection string without the password, the pin, the password, and the root certificate. The string names the
// root certificate at its mounted path, so the container's client checks the server against it (DP98). They go to
// the Agent sealed in the spec, like any --secret (ADR-051 §3), so the chain and the provider's disk never see them.
func connectionSecrets(dir, address string) ([]tenantsecrets.Secret, error) {
	line, _, err := connectionLineFor(dir, address, containerRootPath)
	if err != nil {
		return nil, err
	}
	pin, err := os.ReadFile(filepath.Join(dir, tenantdbkeys.PinFile))
	if err != nil {
		return nil, fmt.Errorf("the pin: %w", err)
	}
	_, password, err := connectionLine(dir, address)
	if err != nil {
		return nil, err
	}
	root, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		return nil, fmt.Errorf("the root certificate: %w", err)
	}
	return []tenantsecrets.Secret{
		{Name: connectionSecretName, Value: []byte(line)},
		{Name: pinSecretName, Value: pin},
		{Name: passwordSecretName, Value: []byte(password)},
		{Name: rootSecretName, Value: root},
	}, nil
}

// joinPath joins a directory and a file name, as the connect files are named.
func joinPath(dir, name string) string {
	return filepath.Join(dir, name)
}
