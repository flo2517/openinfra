package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/internal/tenantsecrets"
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

const connectUsage = `usage: tenantctl database connect --dir <database-directory> --address <private-ipv4> [--show-password]`

// runConnect prints the connection string of a managed database. The address is the database's private
// address on the tenant network. The password is printed only with --show-password.
func runConnect(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("tenantctl database connect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "", "the database's directory, written by `tenantctl database create`")
	address := flags.String("address", "", "the database's private address on the tenant network")
	showPassword := flags.Bool("show-password", false, "also print the password (never printed otherwise)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *address == "" {
		fmt.Fprintln(stderr, connectUsage)
		return errors.New("--dir and --address are required")
	}
	line, password, err := connectionLine(*dir, *address)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, line)
	if *showPassword {
		fmt.Fprintf(stdout, "password: %s\n", password)
	}
	return nil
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
