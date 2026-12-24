package main

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/ownname"
)

// ownResolvers builds the three resolvers of the own-domain checks (ADR-082 Amendment 1): each
// one is a DNS over TLS endpoint ("addr@server-name") or a DNS over HTTPS URL. The endpoints
// are fixed here, never learned from the network, and they must be three different ones.
func ownResolvers(dot, doh []string) ([]ownname.Querier, error) {
	var out []ownname.Querier
	seen := map[string]bool{}
	for _, v := range dot {
		addr, server, ok := strings.Cut(v, "@")
		if !ok || addr == "" || server == "" {
			return nil, errors.New("--own-dot needs addr:port@server-name")
		}
		if seen[addr] {
			return nil, errors.New("the own-domain resolvers must be three different endpoints")
		}
		seen[addr] = true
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
		out = append(out, ownname.DoH(u, nil))
	}
	if len(out) != ownname.Resolvers {
		return nil, errors.New("--own-domain needs exactly three resolvers (--own-dot or --own-doh)")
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
