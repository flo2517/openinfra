package main

import (
	"reflect"
	"testing"
)

func TestTheListenAddressesAreCheckedAtStart(t *testing.T) {
	ok := []struct {
		name, listen, rng string
		want              []string
	}{
		{"one port by default", "127.0.0.1:20500", "", []string{"127.0.0.1:20500"}},
		{"a range of two", "", "127.0.0.1:20500-20501", []string{"127.0.0.1:20500", "127.0.0.1:20501"}},
	}
	for _, c := range ok {
		got, err := listenAddresses(c.listen, c.rng)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s: got %v, %v; want %v", c.name, got, err, c.want)
		}
	}
	refused := []struct{ name, listen, rng string }{
		{"an inverted range", "", "127.0.0.1:20501-20500"},
		{"an oversized range", "", "127.0.0.1:20000-20100"},
		{"a wildcard", "0.0.0.0:20500", ""},
		{"a wildcard range", "", "0.0.0.0:20500-20501"},
		{"a port that is not one", "127.0.0.1:70000", ""},
		{"port zero", "127.0.0.1:0", ""},
		{"a range without a hyphen", "", "127.0.0.1:20500"},
		{"a zero port in a range", "", "127.0.0.1:0-3"},
	}
	for _, c := range refused {
		if got, err := listenAddresses(c.listen, c.rng); err == nil {
			t.Fatalf("%s: accepted as %v", c.name, got)
		}
	}
}
