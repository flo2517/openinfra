package main

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/tenantdbkeys"
)

// A database's keys written by `database create`, in a directory of the test's own.
func databaseDirForTest(t *testing.T) (string, string) {
	t.Helper()
	workload := "0a1b2c3d-0000-4000-8000-00000000abcd"
	material, err := tenantdbkeys.Generate(workload, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	groupID, err := tenantdbkeys.NewGroupID()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := tenantdbkeys.WriteAll(dir, material, groupID); err != nil {
		t.Fatal(err)
	}
	return dir, material.Password
}

// The connection string is printed; the password is not, unless asked for.
func TestConnectPrintsTheStringAndKeepsThePasswordOff(t *testing.T) {
	dir, password := databaseDirForTest(t)
	var out, errOut bytes.Buffer
	if err := runConnect([]string{"--dir", dir, "--address", "10.254.0.2"}, &out, &errOut); err != nil {
		t.Fatalf("connect: %v (%s)", err, errOut.String())
	}
	line := out.String()
	for _, want := range []string{"postgresql://tenant@", ".pgdb.openinfra.internal:5432/app", "hostaddr=10.254.0.2", "sslmode=verify-full"} {
		if !strings.Contains(line, want) {
			t.Fatalf("the string lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, password) || strings.Contains(line, "password") {
		t.Fatalf("the password was printed without --show-password")
	}
	var shown bytes.Buffer
	if err := runConnect([]string{"--dir", dir, "--address", "10.254.0.2", "--show-password"}, &shown, &errOut); err != nil {
		t.Fatalf("connect --show-password: %v", err)
	}
	if !strings.Contains(shown.String(), password) {
		t.Fatalf("--show-password did not print the password")
	}
}

// The submit option gives a container four sealed secrets, with the password only in its own secret.
func TestConnectionSecretsNameTheFourValues(t *testing.T) {
	dir, password := databaseDirForTest(t)
	secrets, err := connectionSecrets(dir, "10.254.0.2")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, s := range secrets {
		names[s.Name] = string(s.Value)
	}
	for _, name := range []string{connectionSecretName, pinSecretName, passwordSecretName, rootSecretName} {
		if names[name] == "" {
			t.Fatalf("the secret %s is missing", name)
		}
	}
	if names[passwordSecretName] != password {
		t.Fatalf("the password secret does not hold the password")
	}
	if !strings.Contains(names[connectionSecretName], "sslrootcert="+url.QueryEscape(containerRootPath)) {
		t.Fatalf("the container's string does not name the mounted root certificate: %s", names[connectionSecretName])
	}
	if !strings.Contains(names[rootSecretName], "BEGIN CERTIFICATE") {
		t.Fatalf("the root secret is not a certificate")
	}
	if strings.Contains(names[connectionSecretName], password) {
		t.Fatalf("the connection string secret holds the password")
	}
}
