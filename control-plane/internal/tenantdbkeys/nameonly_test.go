package tenantdbkeys

import (
	"net/url"
	"strings"
	"testing"
)

// A string without an address names the database only: no hostaddr, so the name is resolved where the
// customer's container is, and the check is still verify-full against that name.
func TestConnectionStringWithoutAddressNamesTheDatabaseOnly(t *testing.T) {
	line := ConnectionString("tenant", "abc.pgdb.openinfra.internal", "", "db", "/run/root.pem")
	u, err := url.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "abc.pgdb.openinfra.internal:5432" {
		t.Fatalf("host = %q, want the name", u.Host)
	}
	if u.Query().Has("hostaddr") {
		t.Fatalf("a name-only string carries hostaddr: %s", line)
	}
	if u.Query().Get("sslmode") != "verify-full" || u.Query().Get("channel_binding") != "disable" {
		t.Fatalf("client settings changed: %s", line)
	}
	if err := CheckConnectionString(line); err != nil {
		t.Fatalf("a name-only string must pass the client check: %v", err)
	}
}

// With an address the string keeps it as hostaddr, and the name stays the host.
func TestConnectionStringWithAddressKeepsTheName(t *testing.T) {
	line := ConnectionString("tenant", "abc.pgdb.openinfra.internal", "10.1.2.3", "db", "/run/root.pem")
	if !strings.Contains(line, "hostaddr=10.1.2.3") || !strings.Contains(line, "abc.pgdb.openinfra.internal:5432") {
		t.Fatalf("string = %s", line)
	}
}
