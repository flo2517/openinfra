package main

// Used only by suite 102 (tests/e2e/suites/102-ingress-declaration.sh), through
//   go test ./cmd/tenantctl -run '^TestSuite102Intake$'
// It signs a declaration the way `tenantctl ingress declare` does, and posts it straight to the
// gateway's intake. It skips tenantctl's client-side consumer check on purpose, so the suite can see
// the gateway's own refusal. It is a test file: the shipped tenantctl binary carries no such path.

import (
	"os"
	"strconv"
	"testing"

	"github.com/openinfra/network/internal/gateway"
)

func suite102Env(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set", name)
	}
	return v
}

func suite102Uint(t *testing.T, name string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(suite102Env(t, name), 10, 64)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

func TestSuite102Intake(t *testing.T) {
	if os.Getenv("SUITE102_WALLET") == "" {
		t.Skip("suite 102 only: SUITE102_WALLET is not set")
	}
	intake := suite102Env(t, "SUITE102_INTAKE")
	lease := suite102Uint(t, "SUITE102_LEASE")
	revision := suite102Uint(t, "SUITE102_REVISION")
	expiry := suite102Uint(t, "SUITE102_EXPIRY")
	want, err := strconv.Atoi(suite102Env(t, "SUITE102_WANT"))
	if err != nil {
		t.Fatalf("SUITE102_WANT: %v", err)
	}
	gatewayKey, err := ingressHex32(suite102Env(t, "SUITE102_GATEWAY"))
	if err != nil {
		t.Fatalf("SUITE102_GATEWAY: %v", err)
	}
	genesis, err := ingressHex32(suite102Env(t, "SUITE102_GENESIS"))
	if err != nil {
		t.Fatalf("SUITE102_GENESIS: %v", err)
	}
	ck, err := loadWalletComposite(os.Getenv("SUITE102_WALLET"))
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Wipe()
	d := gateway.IngressDeclaration{
		Label: "shop", Lease: lease, Port: 8080, Genesis: genesis, Gateway: gatewayKey,
		Revision: revision, Expiry: expiry,
	}
	signed, err := gateway.Sign(ck, d)
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.VerifyDeclaration(signed); err != nil {
		t.Fatalf("the signed declaration does not verify: %v", err)
	}
	body, err := encodeIngressFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	status, reply, err := postIngress(intake, body)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("suite 102 intake answered %d for lease %d, revision %d", status, lease, revision)
	if status != want {
		t.Fatalf("the intake answered %d; the suite expects %d (reply %q)", status, want, reply)
	}
}
