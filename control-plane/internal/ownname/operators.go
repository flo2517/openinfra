package ownname

import (
	"errors"
	"strings"
)

// knownOperators maps the hosts of well-known public resolvers to the operator that runs them
// (DN50). Three resolvers must be run by three different operators: two addresses of one operator
// count once. A host not listed here needs a declared operator name.
var knownOperators = map[string]string{
	"1.1.1.1":            "cloudflare",
	"1.0.0.1":            "cloudflare",
	"cloudflare-dns.com": "cloudflare",
	"8.8.8.8":            "google",
	"8.8.4.4":            "google",
	"dns.google":         "google",
	"9.9.9.9":            "quad9",
	"149.112.112.112":    "quad9",
	"dns.quad9.net":      "quad9",
}

// OperatorOf returns the operator of a resolver host from the built-in list.
func OperatorOf(host string) (string, bool) {
	op, ok := knownOperators[strings.ToLower(host)]
	return op, ok
}

// CheckOperators requires exactly Resolvers operator names, each non-empty and different.
func CheckOperators(ops []string) error {
	if len(ops) != Resolvers {
		return errors.New("the own-domain checks need exactly three resolvers")
	}
	seen := map[string]bool{}
	for _, op := range ops {
		k := strings.ToLower(strings.TrimSpace(op))
		if k == "" {
			return errors.New("every own-domain resolver needs an operator name")
		}
		if seen[k] {
			return errors.New("the own-domain resolvers must be run by three different operators (operator " + k + " is named twice)")
		}
		seen[k] = true
	}
	return nil
}
