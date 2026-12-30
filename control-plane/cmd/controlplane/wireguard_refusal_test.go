package main

import "testing"

func TestWireGuardInterfaceIsRefusedAtStartup(t *testing.T) {
	if err := refuseWireGuardInterface(""); err != nil {
		t.Fatalf("unset must pass: %v", err)
	}
	if err := refuseWireGuardInterface("wg0"); err == nil {
		t.Fatal("a set WIREGUARD_INTERFACE must be refused")
	}
}
