package main

import "testing"

func TestLayerStoredAsOneObjectOnlyAndNodesByIPOnly(t *testing.T) {
	if err := checkOneObject("sha256:aa", 1); err != nil {
		t.Fatalf("one object: %v", err)
	}
	if err := checkOneObject("sha256:aa", 2); err == nil {
		t.Fatal("two objects must be refused before signing")
	}
	if err := checkIPHost("n@10.0.0.1:9000", "10.0.0.1:9000"); err != nil {
		t.Fatalf("IPv4 node: %v", err)
	}
	if err := checkIPHost("n@[::1]:9000", "[::1]:9000"); err != nil {
		t.Fatalf("IPv6 node: %v", err)
	}
	if err := checkIPHost("n@node.example:9000", "node.example:9000"); err == nil {
		t.Fatal("a host name must be refused before signing")
	}
}
