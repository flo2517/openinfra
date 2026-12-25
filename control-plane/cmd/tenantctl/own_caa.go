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

// caaOwnerWith returns the name at which the effective CAA set of name stands: the first name up the
// labels that holds a CAA record. A name with no record, or a lookup that fails, gives name itself.
func caaOwnerWith(ctx context.Context, server, name string, query dnsQueryFunc) string {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := 0; i < len(labels); i++ {
		n := strings.Join(labels[i:], ".")
		answers, err := query(ctx, server, n, typeCAA)
		if err != nil {
			return name
		}
		for _, a := range answers {
			if a.Header.Type == typeCAA {
				return n
			}
		}
	}
	return name
}

// checkOwnCAA applies the CAA rule of ADR-082 Amendment 1 to the whole effective set (DN56): a
// certificate authority may issue as soon as one record allows it, so every issue and issuewild
// record must be nobody (";") or strict, and at least one strict issue record must exist. It returns
// the records to remove, and an error when the rule is not met.
func checkOwnCAA(set []caaRecord, caDomain, accountURI string) ([]caaRecord, error) {
	if caDomain == "" || accountURI == "" {
		return nil, errors.New("--ca-domain and --ca-account-uri are needed: the rule names the customer's authority and account")
	}
	if len(set) == 0 {
		return nil, errors.New("the name has no CAA records: any certificate authority may issue")
	}
	var bad []caaRecord
	strict := false
	for _, r := range set {
		switch strings.ToLower(r.Tag) {
		case "issue", "issuewild":
			if strings.TrimSpace(r.Value) == ";" {
				continue
			}
			if !strictCAA(r.Value, caDomain, accountURI) {
				bad = append(bad, r)
				continue
			}
			if strings.ToLower(r.Tag) == "issue" {
				strict = true
			}
		default:
			// iodef, issuemail and unknown properties do not decide issuance
		}
	}
	if len(bad) > 0 {
		return bad, errors.New("some CAA records let another authority, account or method issue")
	}
	if !strict {
		return nil, errors.New("no issue record names the customer's authority, account and dns-01")
	}
	return nil, nil
}

// strictCAA reports whether one issue value names exactly the customer's authority, with their
// account given once and dns-01 given once as the only method.
func strictCAA(value, caDomain, accountURI string) bool {
	parts := strings.Split(value, ";")
	if !strings.EqualFold(strings.TrimSpace(parts[0]), caDomain) {
		return false
	}
	accounts, methods := 0, 0
	account, method := "", ""
	for _, p := range parts[1:] {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch strings.ToLower(kv[0]) {
		case "accounturi":
			accounts++
			account = kv[1]
		case "validationmethods":
			methods++
			method = kv[1]
		}
	}
	return accounts == 1 && methods == 1 && account == accountURI && method == "dns-01"
}

// ownCAAGate checks the name's CAA rule before a declaration is sent. When the rule is not met it
// prints the records to remove and the records to add, and refuses, unless --allow-unrestricted-caa.
func ownCAAGate(ctx context.Context, f *ownFlags, name string, out io.Writer) error {
	server, err := ownDNSServer(*f.dns)
	if err != nil {
		return err
	}
	set, err := ownCAAFor(ctx, server, name)
	if err != nil {
		return fmt.Errorf("CAA check for %s: %w", name, err)
	}
	bad, err := checkOwnCAA(set, *f.caDomain, *f.caURI)
	if err == nil {
		return nil
	}
	if *f.allowCAA {
		fmt.Fprintf(out, "CAA: %v. Going on: --allow-unrestricted-caa is set.\n", err)
		return nil
	}
	// The advice always names the customer's own name, and never a parent: a rule put on a parent
	// domain would stop the customer's other sites from renewing their certificates. A record found
	// at a parent is only reported, so the customer knows where it stands and leaves it alone.
	// A record that stands at a parent is the parent's: nothing is removed at the name for it.
	if owner := caaOwnerWith(ctx, server, name, dnsQuery); owner != name {
		fmt.Fprintf(out, "a CAA record stands at %s, above this name: leave it as it is and add the rule at %s only\n", owner, name)
	} else {
		for _, r := range bad {
			fmt.Fprintf(out, "remove this CAA record at %s: %s CAA 0 %s \"%s\"\n", name, name, r.Tag, r.Value)
		}
	}
	if *f.caDomain != "" && *f.caURI != "" {
		fmt.Fprintf(out, "add at %s:\n  %s CAA 0 issue \"%s; accounturi=%s; validationmethods=dns-01\"\n  %s CAA 0 issuewild \";\"\n",
			name, name, *f.caDomain, *f.caURI, name)
	}
	fmt.Fprintln(out, "Note: certificate authorities must honour accounturi and validationmethods only from 15 March 2027; check that yours does.")
	return fmt.Errorf("CAA: %w (pass --allow-unrestricted-caa to go on anyway)", err)
}
