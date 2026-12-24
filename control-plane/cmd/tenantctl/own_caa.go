package main

// DNS lookups for the own-domain commands: the TXT strings of a name, and the CAA records that
// decide whether the customer's certificate authority account is the only one that may issue
// (ADR-082 Amendment 1). The lookup climbs from the full name to the top label (RFC 8659 §3) and
// uses the first set it finds. A lookup that does not answer fails closed.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// typeCAA is the CAA record type (RFC 8659). The DNS library has no body type for it.
const typeCAA dnsmessage.Type = 257

// caaRecord is one CAA property: its tag and value (RFC 8659 §4).
type caaRecord struct {
	Tag   string
	Value string
}

// parseCAA reads the rdata of a CAA record: flags, tag length, tag, value.
func parseCAA(data []byte) (caaRecord, error) {
	if len(data) < 2 || int(data[1]) == 0 || 2+int(data[1]) > len(data) {
		return caaRecord{}, errors.New("malformed CAA record")
	}
	tl := int(data[1])
	return caaRecord{Tag: string(data[2 : 2+tl]), Value: string(data[2+tl:])}, nil
}

// ownCAAFor returns the effective CAA set of a name. Tests replace it.
var ownCAAFor = func(ctx context.Context, server, name string) ([]caaRecord, error) {
	return effectiveCAA(ctx, server, name, dnsQuery)
}

// dnsQueryFunc asks one resolver one question and returns the answer section.
type dnsQueryFunc func(ctx context.Context, server, name string, qtype dnsmessage.Type) ([]dnsmessage.Resource, error)

// ownDNSServer returns the resolver: the flag, else the first nameserver of /etc/resolv.conf.
func ownDNSServer(flagValue string) (string, error) {
	if flagValue != "" {
		if _, _, err := net.SplitHostPort(flagValue); err != nil {
			return "", fmt.Errorf("--dns needs host:port: %w", err)
		}
		return flagValue, nil
	}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return "", errors.New("no resolver: pass --dns host:port")
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			return net.JoinHostPort(fields[1], "53"), nil
		}
	}
	return "", errors.New("no nameserver in /etc/resolv.conf: pass --dns host:port")
}

// dnsQuery sends one UDP question with a random ID and checks that the answer is for it.
// A truncated answer is an error: this tool does not fall back to TCP.
func dnsQuery(ctx context.Context, server, name string, qtype dnsmessage.Type) ([]dnsmessage.Resource, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	n, err := dnsmessage.NewName(dnsFQDN(name))
	if err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		k, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		var m dnsmessage.Message
		if err := m.Unpack(buf[:k]); err != nil || m.Header.ID != id || !m.Header.Response {
			continue // a stray datagram is not the answer
		}
		if m.Header.Truncated {
			return nil, errors.New("the answer is truncated")
		}
		switch m.Header.RCode {
		case dnsmessage.RCodeSuccess:
			return m.Answers, nil
		case dnsmessage.RCodeNameError:
			return nil, nil
		default:
			return nil, fmt.Errorf("resolver answered %s", m.Header.RCode)
		}
	}
}

func dnsFQDN(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// ownTXTLookup returns the TXT strings of _openinfra.<name>, each string joined from its parts.
func ownTXTLookup(ctx context.Context, server, name string) ([]string, error) {
	answers, err := dnsQuery(ctx, server, "_openinfra."+name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range answers {
		if txt, ok := a.Body.(*dnsmessage.TXTResource); ok {
			out = append(out, strings.Join(txt.TXT, ""))
		}
	}
	return out, nil
}

// effectiveCAA climbs from the name to the top label and returns the first CAA set it finds.
// A lookup error at any level is an error, so the caller refuses.
func effectiveCAA(ctx context.Context, server, name string, query dnsQueryFunc) ([]caaRecord, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := 0; i < len(labels); i++ {
		n := strings.Join(labels[i:], ".")
		answers, err := query(ctx, server, n, typeCAA)
		if err != nil {
			return nil, fmt.Errorf("CAA lookup at %s: %w", n, err)
		}
		var set []caaRecord
		for _, a := range answers {
			raw, ok := a.Body.(*dnsmessage.UnknownResource)
			if !ok || a.Header.Type != typeCAA {
				continue
			}
			rec, err := parseCAA(raw.Data)
			if err != nil {
				return nil, fmt.Errorf("CAA record at %s: %w", n, err)
			}
			set = append(set, rec)
		}
		if len(set) > 0 {
			return set, nil
		}
	}
	return nil, nil
}

// checkOwnCAA accepts a CAA set that names accountURI for issue or issuewild with the DNS-01 method.
// An empty set, or one that names no such account, does not restrict issuance to the customer.
func checkOwnCAA(set []caaRecord, accountURI string) error {
	if accountURI == "" {
		return errors.New("no --ca-account-uri given: the name's issuance is not restricted to the customer's account")
	}
	for _, r := range set {
		tag := strings.ToLower(r.Tag)
		if tag != "issue" && tag != "issuewild" {
			continue
		}
		parts := strings.Split(r.Value, ";")
		var account, methods string
		for _, p := range parts[1:] {
			kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
			if len(kv) != 2 {
				continue
			}
			switch strings.ToLower(kv[0]) {
			case "accounturi":
				account = kv[1]
			case "validationmethods":
				methods = kv[1]
			}
		}
		if account != accountURI {
			continue
		}
		for _, m := range strings.Split(methods, ",") {
			if strings.TrimSpace(m) == "dns-01" {
				return nil
			}
		}
	}
	return errors.New("the name's CAA records do not restrict issuance to the customer's account with dns-01")
}

// ownCAAGate checks the name's CAA rule before a declaration is sent. Without the rule it refuses,
// and prints the record to add, unless --allow-unrestricted-caa is set.
func ownCAAGate(ctx context.Context, f *ownFlags, name string, out io.Writer) error {
	server, err := ownDNSServer(*f.dns)
	if err != nil {
		return err
	}
	set, err := ownCAAFor(ctx, server, name)
	if err != nil {
		return fmt.Errorf("CAA check for %s: %w", name, err)
	}
	err = checkOwnCAA(set, *f.caURI)
	if err == nil {
		return nil
	}
	if *f.allowCAA {
		fmt.Fprintf(out, "CAA: %v. Going on: --allow-unrestricted-caa is set.\n", err)
		return nil
	}
	fmt.Fprintf(out, "add this CAA record at %s, then run again:\n  %s CAA 0 issue \"%s; accounturi=%s; validationmethods=dns-01\"\n",
		name, name, *f.caDomain, *f.caURI)
	return fmt.Errorf("CAA: %w (pass --allow-unrestricted-caa to go on anyway)", err)
}
