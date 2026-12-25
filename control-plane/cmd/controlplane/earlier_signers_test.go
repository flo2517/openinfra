package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseEarlierSigners(t *testing.T) {
	first, second := [32]byte{1}, [32]byte{2}
	hexOf := func(b string) string { return b + strings.Repeat("00", 31) }
	got, err := parseEarlierSigners(" " + hexOf("01") + ", " + hexOf("02"))
	if err != nil || !reflect.DeepEqual(got, [][32]byte{first, second}) {
		t.Fatalf("keys = %x, %v", got, err)
	}
	for _, empty := range []string{"", "  "} {
		if got, err := parseEarlierSigners(empty); err != nil || got != nil {
			t.Fatalf("parse(%q) = %x, %v; want no keys", empty, got, err)
		}
	}
	for _, bad := range []string{"abcd", hexOf("zz"), hexOf("01") + ",", hexOf("01") + " " + hexOf("02")} {
		if _, err := parseEarlierSigners(bad); err == nil {
			t.Fatalf("parse(%q) was accepted", bad)
		}
	}
}
