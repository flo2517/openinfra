package networkvalidator

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// The network's published mailbox list (ADR-013 Amendment 2). It lives in the
// chain spec's properties, and both the Agents and the validators read it from the
// spec file they were given. The genesis hash does not cover the properties, so the
// list is never read from a node's RPC.
//
// The Agent's reader is provider-agent/crates/agent-cli/src/network_mailboxes.rs.
// Both must accept and refuse the same lists: testdata/network-mailboxes.json.

const (
	// NetworkMailboxesProperty is the key in the chain spec's properties.
	NetworkMailboxesProperty = "endpointMailboxes"
	maxNetworkMailboxes      = 8
	maxMailboxURLBytes       = 255
	maxOperatorBytes         = 64
)

var (
	hostPattern     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	numericLabel    = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)
	portPattern     = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	prefixPattern   = regexp.MustCompile(`^(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$`)
	operatorPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._-]*[A-Za-z0-9.])?$`)
)

// NetworkMailboxes is the published list.
type NetworkMailboxes struct {
	Mailboxes []Mailbox
	// Hash is the same on the Agent and on the validator for the same list, so
	// operators can compare the value both print at start.
	Hash [32]byte
}

// NetworkMailboxesFromSpec reads the list from a chain spec file. It returns nil
// when the spec publishes none.
func NetworkMailboxesFromSpec(path string) (*NetworkMailboxes, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var spec map[string]json.RawMessage
	if err := json.Unmarshal(contents, &spec); err != nil {
		return nil, fmt.Errorf("the chain spec is not a JSON object: %w", err)
	}
	if spec["genesis"] == nil {
		return nil, errors.New("the file has no genesis: it is not a chain spec")
	}
	var properties map[string]json.RawMessage
	if raw, ok := spec["properties"]; ok {
		if err := json.Unmarshal(raw, &properties); err != nil {
			return nil, errors.New("the chain spec's properties are not a JSON object")
		}
	}
	raw, ok := properties[NetworkMailboxesProperty]
	if !ok {
		return nil, nil
	}
	return ParseNetworkMailboxes(raw)
}

// ParseNetworkMailboxes checks the value of the property. One bad entry refuses the
// whole list: a list with a hole would count differently on each side.
func ParseNetworkMailboxes(raw json.RawMessage) (*NetworkMailboxes, error) {
	var entries []map[string]any
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, errors.New("the published mailbox list is not an array of objects")
	}
	if len(entries) == 0 || len(entries) > maxNetworkMailboxes {
		return nil, fmt.Errorf("the published mailbox list has %d entries, not 1 to %d", len(entries), maxNetworkMailboxes)
	}
	list := &NetworkMailboxes{}
	hash := sha256.New()
	seen := map[string]bool{}
	for index, entry := range entries {
		mailbox, err := parseNetworkMailbox(entry)
		if err != nil {
			return nil, fmt.Errorf("published mailbox list, entry %d: %w", index+1, err)
		}
		if seen[mailbox.identity()] {
			return nil, fmt.Errorf("published mailbox list, entry %d: this mailbox is listed twice", index+1)
		}
		seen[mailbox.identity()] = true
		fmt.Fprintf(hash, "%s\n%s\n%s\n", entry["url"], hex.EncodeToString(mailbox.authorities[0][:]), mailbox.operator)
		list.Mailboxes = append(list.Mailboxes, mailbox)
	}
	hash.Sum(list.Hash[:0])
	return list, nil
}

func parseNetworkMailbox(entry map[string]any) (Mailbox, error) {
	fields := map[string]string{}
	for _, name := range []string{"url", "ca", "operator"} {
		value, ok := entry[name].(string)
		if !ok {
			return Mailbox{}, fmt.Errorf("%q must be a string", name)
		}
		fields[name] = value
	}
	if len(entry) != len(fields) {
		return Mailbox{}, errors.New("an entry has exactly the fields url, ca and operator")
	}
	if len(fields["operator"]) > maxOperatorBytes || !operatorPattern.MatchString(fields["operator"]) {
		return Mailbox{}, errors.New("operator must be 1 to 64 letters, digits, spaces, dots, dashes or underscores")
	}
	if err := checkPublishedURL(fields["url"]); err != nil {
		return Mailbox{}, err
	}
	mailbox, err := ParseMailbox(fields["url"], false)
	if err != nil {
		return Mailbox{}, err
	}
	certificate, err := parsePublishedCA(fields["ca"])
	if err != nil {
		return Mailbox{}, err
	}
	mailbox.trust([]*x509.Certificate{certificate})
	mailbox.operator = fields["operator"]
	return mailbox, nil
}

// checkPublishedURL accepts one spelling of https://host[:port][/prefix], so both
// sides read the same host and nothing needs normalising. No error quotes the URL.
func checkPublishedURL(raw string) error {
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok || len(raw) > maxMailboxURLBytes {
		return errors.New("url must start with https:// and hold at most 255 characters")
	}
	authority := rest
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority = rest[:slash]
		if !prefixPattern.MatchString(rest[slash:]) {
			return errors.New("the path in url must be plain segments, with no slash at the end")
		}
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return errors.New("the IPv6 address in url has no closing bracket")
		}
		addr, err := netip.ParseAddr(authority[1:end])
		if err != nil || !addr.Is6() || addr.Zone() != "" || addr.String() != authority[1:end] {
			return errors.New("the IPv6 address in url is not in its canonical form")
		}
		host, port = "", authority[end+1:]
	} else if colon := strings.IndexByte(authority, ':'); colon >= 0 {
		host, port = authority[:colon], authority[colon:]
	}
	if port != "" {
		number, err := strconv.ParseUint(strings.TrimPrefix(port, ":"), 10, 16)
		if port[0] != ':' || !portPattern.MatchString(port[1:]) || err != nil || number == 0 {
			return errors.New("the port in url is not a number from 1 to 65535")
		}
	}
	if strings.HasPrefix(authority, "[") {
		return nil
	}
	if !hostPattern.MatchString(host) {
		return errors.New("the host in url must be a lower-case name or an IP address")
	}
	if numericLabel.MatchString(host[strings.LastIndexByte(host, '.')+1:]) {
		if addr, err := netip.ParseAddr(host); err != nil || addr.String() != host {
			return errors.New("the host in url is not a dotted IPv4 address")
		}
	}
	return nil
}

// parsePublishedCA reads the one certificate of an entry: an Ed25519 authority
// (ADR-048), and nothing else in the string.
func parsePublishedCA(text string) (*x509.Certificate, error) {
	if !strings.HasPrefix(text, "-----BEGIN CERTIFICATE-----\n") || strings.Count(text, "-----BEGIN") != 1 {
		return nil, errors.New("ca must be exactly one PEM certificate")
	}
	block, rest := pem.Decode([]byte(text))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("ca must be exactly one PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("ca does not parse as a certificate")
	}
	if _, ok := certificate.PublicKey.(ed25519.PublicKey); !ok || !certificate.IsCA {
		return nil, errors.New("ca must be a certificate authority with an Ed25519 key")
	}
	return certificate, nil
}

// Operator is who runs the mailbox, as the published list names them.
func (m Mailbox) Operator() string { return m.operator }

// identity names a mailbox whatever its configuration's spelling.
func (m Mailbox) identity() string {
	port := m.base.Port()
	if port == "" {
		port = map[bool]string{true: "443", false: "80"}[m.TLS()]
	}
	return strings.ToLower(m.base.Hostname()) + " " + port + " " + strings.TrimRight(m.base.Path, "/")
}

// SharesAMailbox reports whether the two lists name at least one common mailbox.
func SharesAMailbox(a, b []Mailbox) bool {
	for _, one := range a {
		for _, other := range b {
			if one.identity() == other.identity() {
				return true
			}
		}
	}
	return false
}

// sameParty reports whether one party could answer for both mailboxes: the same
// host, a common authority key, or the same named operator (HT2). An http mailbox (a
// dev run) has no authority, and each one counts by itself.
func sameParty(a, b Mailbox) bool {
	if !a.TLS() || !b.TLS() {
		return false
	}
	if strings.EqualFold(a.base.Hostname(), b.base.Hostname()) || (a.operator != "" && strings.EqualFold(a.operator, b.operator)) {
		return true
	}
	for _, one := range a.authorities {
		for _, other := range b.authorities {
			if one == other {
				return true
			}
		}
	}
	return false
}

// partiesOf gives each mailbox the number of its party. Mailboxes linked through a
// third one are one party.
func partiesOf(mailboxes []Mailbox) []int {
	party := make([]int, len(mailboxes))
	for i := range mailboxes {
		party[i] = i
		for j := range i {
			if party[i] == party[j] || !sameParty(mailboxes[i], mailboxes[j]) {
				continue
			}
			from, to := party[i], party[j]
			for k := range i + 1 {
				if party[k] == from {
					party[k] = to
				}
			}
		}
	}
	return party
}

// countParties counts the different numbers partiesOf gave.
func countParties(parties []int) int {
	seen := map[int]bool{}
	for _, party := range parties {
		seen[party] = true
	}
	return len(seen)
}

// DistinctParties counts the mailboxes that no single party can answer for
// together.
func DistinctParties(mailboxes []Mailbox) int { return countParties(partiesOf(mailboxes)) }

// ConfiguredMailboxes reads an operator's own list: comma-separated URLs, and the CA
// file of each in the same order. One CA file for several mailboxes is accepted, and
// they then count as one party.
func ConfiguredMailboxes(urls, caFiles string, allowHTTP bool) ([]Mailbox, error) {
	var files []string
	if caFiles != "" {
		files = strings.Split(caFiles, ",")
	}
	items := strings.Split(urls, ",")
	if len(files) > 1 && len(files) != len(items) {
		return nil, fmt.Errorf("VALIDATOR_ENDPOINT_MAILBOX_CA_FILE names %d files for %d mailboxes: give one per mailbox, in the same order", len(files), len(items))
	}
	var mailboxes []Mailbox
	for index, item := range items {
		mailbox, err := ParseMailbox(strings.TrimSpace(item), allowHTTP)
		if err != nil {
			return nil, fmt.Errorf("VALIDATOR_ENDPOINT_MAILBOXES entry %d: %w", index+1, err)
		}
		if mailbox.TLS() {
			if len(files) == 0 {
				return nil, errors.New("VALIDATOR_ENDPOINT_MAILBOX_CA_FILE is required with https:// mailboxes: the PEM certificate that signs each one's")
			}
			bundle, err := os.ReadFile(strings.TrimSpace(files[min(index, len(files)-1)]))
			if err != nil {
				return nil, fmt.Errorf("VALIDATOR_ENDPOINT_MAILBOX_CA_FILE: %w", err)
			}
			if err := mailbox.TrustCAs(bundle); err != nil {
				return nil, fmt.Errorf("VALIDATOR_ENDPOINT_MAILBOX_CA_FILE: %w", err)
			}
		}
		mailboxes = append(mailboxes, mailbox)
	}
	return mailboxes, nil
}
