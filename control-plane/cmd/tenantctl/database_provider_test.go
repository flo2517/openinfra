package main

import (
	"strings"
	"testing"
)

// A connecting container on another provider than its database is refused, and the message says so and names both.
func TestContainerElsewhereNamesBothProvidersAndDeliversNothing(t *testing.T) {
	database := [32]byte{1}
	container := [32]byte{2}
	err := containerElsewhere(database, container)
	if err == nil {
		t.Fatal("a container on another provider must be refused")
	}
	for _, want := range []string{"nothing is delivered", "Do not fund the escrow", "0100000000", "0200000000"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the message %q lacks %q", err.Error(), want)
		}
	}
}

// The connecting notice names the database's provider and says what happens when the container lands elsewhere.
func TestConnectNoticeNamesTheDatabaseProvider(t *testing.T) {
	notice := connectNotice([32]byte{0xab})
	if !strings.Contains(notice, "runs on provider ab00") || !strings.Contains(notice, "stops before delivery") {
		t.Fatalf("the notice %q does not name the provider and the stop", notice)
	}
}
