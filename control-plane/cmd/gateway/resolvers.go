package main

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/ownname"
)

// ownResolvers builds the three resolvers of the own-domain checks (ADR-082 Amendment 1): each
// one is a DNS over TLS endpoint ("addr@server-name") or a DNS over HTTPS URL. The endpoints
// are fixed here, never learned from the network, and they must be three different ones.
//
// DN50: the three must be run by three different operators. The operator of a host comes from
// the built-in list, or from --own-operator host=name; a resolver with no operator is refused.
func ownResolvers(dot, doh, declared []string) ([]ownname.Querier, error) {
	var out []ownname.Querier
	var ops []string
	seen := map[string]bool{}
	named := map[string]string{}
	for _, v := range declared {
		host, op, ok := strings.Cut(v, "=")
		if !ok || host == "" || strings.TrimSpace(op) == "" {
			return nil, errors.New("--own-operator needs host=name")
		}
		named[strings.ToLower(host)] = strings.TrimSpace(op)
	}
	operatorFor := func(host string) (string, error) {
		if op, ok := named[strings.ToLower(host)]; ok {
			return op, nil
		}
		if op, ok := ownname.OperatorOf(host); ok {
			return op, nil
		}
		return "", errors.New("resolver " + host + " has no known operator: name it with --own-operator " + host + "=<name>")
	}
	for _, v := range dot {
		addr, server, ok := strings.Cut(v, "@")
		if !ok || addr == "" || server == "" {
			return nil, errors.New("--own-dot needs addr:port@server-name")
		}
		if seen[addr] {
			return nil, errors.New("the own-domain resolvers must be three different endpoints")
		}
		seen[addr] = true
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("--own-dot needs addr:port@server-name")
		}
		op, err := operatorFor(host)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
		out = append(out, ownname.DoT(addr, server, nil))
	}
	for _, u := range doh {
		if !strings.HasPrefix(u, "https://") {
			return nil, errors.New("--own-doh needs an https URL")
		}
		if seen[u] {
			return nil, errors.New("the own-domain resolvers must be three different endpoints")
		}
		seen[u] = true
		parsed, err := url.Parse(u)
		if err != nil || parsed.Hostname() == "" {
			return nil, errors.New("--own-doh needs an https URL")
		}
		op, err := operatorFor(parsed.Hostname())
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
		out = append(out, ownname.DoH(u, nil))
	}
	if len(out) != ownname.Resolvers {
		return nil, errors.New("--own-domain needs exactly three resolvers (--own-dot or --own-doh)")
	}
	if err := ownname.CheckOperators(ops); err != nil {
		return nil, err
	}
	return out, nil
}

// ownRecordCheck judges the declared strings on the three resolvers: two of three must agree.
func ownRecordCheck(qs []ownname.Querier) gateway.OwnRecordCheck {
	return func(ctx context.Context, recordName string, wants [][32]byte) []ownname.Outcome {
		return ownname.CheckNames(ctx, qs, recordName, wants)
	}
}

// ownCNAMECheck says whether the full name is a CNAME: any answering resolver that sees one
// counts, so a CNAME refuses; two answers are needed to say it is not one.
func ownCNAMECheck(qs []ownname.Querier) gateway.OwnCNAMECheck {
	return func(ctx context.Context, name string) (bool, bool) {
		answered, cname := 0, false
		for _, q := range qs {
			c, ok := q.(interface {
				IsCNAME(context.Context, string) (bool, bool)
			})
			if !ok {
				continue
			}
			is, ans := c.IsCNAME(ctx, name)
			if ans {
				answered++
				cname = cname || is
			}
		}
		if cname {
			return true, true
		}
		return false, answered >= 2
	}
}

// loopbackOnly refuses any listen address that is not a loopback address (DN43). There is no
// override: no public port opens without the owner's own decision.
func loopbackOnly(addr string) error {
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("listen address " + addr + " is not host:port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("listen address " + addr + " is not a loopback address; the gateway listens on loopback only")
	}
	return nil
}
