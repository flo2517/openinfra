package main

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/ownname"
)

// ownResolvers builds the three resolvers of the own-domain checks (ADR-082 Amendment 1): each
// one is a DNS over TLS endpoint ("addr@server-name") or a DNS over HTTPS URL. The endpoints
// are fixed here, never learned from the network, and they must be three different ones.
//
// The three must be run by three different operators. The operator of a resolver comes from
// the built-in list (by its address or its server name), or from --own-operator host=name for a
// host the list does not know. The built-in name wins over --own-operator, the server name
// counts as much as the address, and two resolvers in one registered domain are refused.
func ownResolvers(dot, doh, declared []string) ([]ownname.Querier, error) {
	var out []ownname.Querier
	var ops []string
	seenEndpoint := map[string]bool{}
	seenDomain := map[string]bool{}
	named := map[string]string{}
	for _, v := range declared {
		host, op, ok := strings.Cut(v, "=")
		if !ok || host == "" || strings.TrimSpace(op) == "" {
			return nil, errors.New("--own-operator needs host=name")
		}
		named[strings.ToLower(host)] = strings.TrimSpace(op)
	}
	// operatorOf: a built-in operator for the host or the server name wins; the two must agree.
	operatorOf := func(host, server string) (string, error) {
		builtin, hasBuiltin := ownname.OperatorOf(host)
		if byName, ok := ownname.OperatorOf(server); ok {
			if hasBuiltin && byName != builtin {
				return "", errors.New("resolver " + host + " and server name " + server + " belong to different built-in operators")
			}
			builtin, hasBuiltin = byName, true
		}
		if hasBuiltin {
			if op, ok := named[strings.ToLower(host)]; ok && op != builtin {
				return "", errors.New("--own-operator " + host + "=" + op + " cannot change the built-in operator " + builtin)
			}
			return builtin, nil
		}
		if op, ok := named[strings.ToLower(host)]; ok {
			return op, nil
		}
		return "", errors.New("resolver " + host + " has no known operator: name it with --own-operator " + host + "=<name>")
	}
	// domainOf is the registered domain of a server name, approximated by its last two labels.
	domainOf := func(server string) string {
		if ip := net.ParseIP(server); ip != nil {
			return ip.String()
		}
		labels := strings.Split(strings.ToLower(strings.TrimSuffix(server, ".")), ".")
		if len(labels) <= 2 {
			return strings.Join(labels, ".")
		}
		return strings.Join(labels[len(labels)-2:], ".")
	}
	claimDomain := func(server string) error {
		d := domainOf(server)
		if seenDomain[d] {
			return errors.New("two own-domain resolvers share the registered domain " + d + ": they need three different operators")
		}
		seenDomain[d] = true
		return nil
	}
	for _, v := range dot {
		addr, server, ok := strings.Cut(v, "@")
		if !ok || addr == "" || server == "" {
			return nil, errors.New("--own-dot needs addr:port@server-name")
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("--own-dot needs addr:port@server-name")
		}
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum <= 0 || portNum > 65535 {
			return nil, errors.New("--own-dot needs addr:port@server-name")
		}
		// The parsed endpoint: 0853 and 853 are one port, 1.1.1.1 and 01.1.1.1 are not both allowed.
		key := strings.ToLower(host) + ":" + strconv.Itoa(portNum)
		if ip := net.ParseIP(host); ip != nil {
			key = ip.String() + ":" + strconv.Itoa(portNum)
		}
		if seenEndpoint[key] {
			return nil, errors.New("the own-domain resolvers must be three different endpoints")
		}
		seenEndpoint[key] = true
		op, err := operatorOf(host, server)
		if err != nil {
			return nil, err
		}
		if err := claimDomain(server); err != nil {
			return nil, err
		}
		ops = append(ops, op)
		out = append(out, ownname.DoT(addr, server, nil))
	}
	for _, u := range doh {
		if !strings.HasPrefix(u, "https://") {
			return nil, errors.New("--own-doh needs an https URL")
		}
		parsed, err := url.Parse(u)
		if err != nil || parsed.Hostname() == "" {
			return nil, errors.New("--own-doh needs an https URL")
		}
		key := strings.ToLower(u)
		if seenEndpoint[key] {
			return nil, errors.New("the own-domain resolvers must be three different endpoints")
		}
		seenEndpoint[key] = true
		op, err := operatorOf(parsed.Hostname(), parsed.Hostname())
		if err != nil {
			return nil, err
		}
		if err := claimDomain(parsed.Hostname()); err != nil {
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
