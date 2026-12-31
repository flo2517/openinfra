package main

// The tenant's own-domain names (ADR-082 Amendment 1): declare, resign, withdraw and status.
//
// A declaration is signed with the wallet's composite key (loadWalletComposite), so no new secret
// is kept. The account is the lease's consumer on the finalized chain, not the wallet's key: after
// a rotation the account stays and its present key changes (ADR-049 Amendment 6). A write is made
// only with the account's present key, read from the chain at the same head as the lease.
//
// The state file holds one account's names on one chain, mode 0600, written atomically. It holds
// nothing secret. Revision = max(current unix time, last stored revision + 1), so a withdrawal from
// another computer works when the name and the lease are given.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/ownname"
	"github.com/openinfra/network/pkg/tenantclient"
)

// ownTXTPrefix starts the string published in the TXT set of _openinfra.<name>.
const ownTXTPrefix = "v=oi4 h="

// ownHeadWindow is the longest a declaration may run past the finalized head.
const ownHeadWindow = 28800

// ownEntry is one lease's declaration for a name, as last accepted by the gateway.
type ownEntry struct {
	Lease    uint64 `json:"lease"`
	Port     uint16 `json:"port"`
	Gateway  string `json:"gateway"`
	Genesis  string `json:"genesis"`
	Key      string `json:"key"`      // the Ed25519 half the declaration was signed with, hex
	Revision uint64 `json:"revision"` // the last revision the gateway accepted
	Expiry   uint64 `json:"expiry"`
	H        string `json:"h"` // the record hash, hex
}

// ownStringKept reports whether a stored lease of the name, other than skip, still uses the string h.
// A string is keyed by its hash, which has no lease in it, so two leases can share one.
func ownStringKept(nm *ownName, h, skip string) bool {
	for lk, e := range nm.Leases {
		if lk != skip && e.H == h {
			return true
		}
	}
	return false
}

// ownName is one name of the account: its salt and its lease entries.
type ownName struct {
	Salt   string               `json:"salt"`
	Leases map[string]*ownEntry `json:"leases"`
}

// ownState is the state file of one chain and account.
type ownState struct {
	Genesis string              `json:"genesis"`
	Account string              `json:"account"`
	Names   map[string]*ownName `json:"names"`
}

// ownChain is the finalized read the tool needs. *blockchainbridge.Registrar satisfies it.
type ownChain interface {
	ReadHead(ctx context.Context) (string, error)
	HeaderNumberAt(ctx context.Context, head string) (uint64, error)
	FinalizedLeaseFactsAt(ctx context.Context, head string, lease uint64) (blockchainbridge.LeaseFacts, bool, error)
	PresentKeyAt(ctx context.Context, head string, account [32]byte) ([32]byte, error)
}

// ownChainOpen connects to the chain's JSON-RPC endpoint. Tests replace it.
var ownChainOpen = func(chainURL string, trust bool) (ownChain, error) {
	endpoints, err := tenantclient.ParseEndpoints(chainURL)
	if err != nil {
		return nil, err
	}
	if err := checkChainTrust(endpoints, trust, os.Stderr); err != nil {
		return nil, err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return nil, err
	}
	return blockchainbridge.NewReadOnlyRegistrar(rpc)
}

// ownSigner loads the wallet's composite key. Tests replace it.
var ownSigner = func(walletPath string) (*compositesig.PrivateKey, error) {
	return loadWalletComposite(walletPath)
}

// ownLeaseState is what the finalized chain says about one lease.
type ownLeaseState struct {
	Account [32]byte // the lease's consumer: the account
	Present [32]byte // the account's present key (Ed25519 half)
	Number  uint64   // the finalized head's number
}

// errOwnLeaseEnded is the clear chain answer that a lease is over: not on chain, not active, or
// past its end. Any other error is not an answer about the lease.
var errOwnLeaseEnded = errors.New("lease is over")

// readOwnLease reads a lease at the finalized head. The lease must be live: Active and before its end.
func readOwnLease(ctx context.Context, ch ownChain, lease uint64) (ownLeaseState, error) {
	var out ownLeaseState
	head, err := ch.ReadHead(ctx)
	if err != nil {
		return out, fmt.Errorf("read the finalized head: %w", err)
	}
	if out.Number, err = ch.HeaderNumberAt(ctx, head); err != nil {
		return out, fmt.Errorf("read the head's number: %w", err)
	}
	facts, found, err := ch.FinalizedLeaseFactsAt(ctx, head, lease)
	if err != nil {
		return out, fmt.Errorf("read lease %d: %w", lease, err)
	}
	if !found {
		return out, fmt.Errorf("lease %d is not on chain: %w", lease, errOwnLeaseEnded)
	}
	if !facts.Active || out.Number >= uint64(facts.End) {
		return out, fmt.Errorf("lease %d is not live at the finalized head: %w", lease, errOwnLeaseEnded)
	}
	out.Account = facts.Consumer
	if out.Present, err = ch.PresentKeyAt(ctx, head, facts.Consumer); err != nil {
		return out, fmt.Errorf("read the account's present key: %w", err)
	}
	return out, nil
}

// requirePresent refuses to sign with a key that is not the account's present key: the gateway
// would refuse it too (DN30), and a clear message beats a 409.
func requirePresent(ck *compositesig.PrivateKey, ls ownLeaseState) error {
	if !bytes.Equal(ck.PublicKey()[:32], ls.Present[:]) {
		return errors.New("the wallet's key is not the account's present key on chain: sign with the wallet that holds the present key")
	}
	return nil
}

func ownStatePath(dir, genesis, account string) string {
	return filepath.Join(dir, canonicalGenesisHex(genesis)+"-"+account+".json")
}

// canonicalGenesisHex is the genesis spelled one way: lower case, no 0x. The
// state file is named from it, so "0xAB..." and "ab..." name the same record.
func canonicalGenesisHex(genesis string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(genesis), "0x"))
}

func loadOwnState(path, genesis, account string) (*ownState, error) {
	st := &ownState{Genesis: genesis, Account: account, Names: map[string]*ownName{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("the own-domain state at %s is unreadable: %w", path, err)
	}
	if st.Names == nil {
		st.Names = map[string]*ownName{}
	}
	return st, nil
}

// saveOwnState writes the state atomically with mode 0600: the file is synced
// before the rename, and the folder after it. The state holds the salt of a
// name already printed for the customer, so a crash must not lose it.
func saveOwnState(path string, st *ownState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileDurable(path, append(b, '\n'))
}

// nextRevision is the larger of the current time and the last stored revision plus one.
func nextRevision(last uint64, now time.Time) uint64 {
	r := uint64(now.Unix())
	if last+1 > r {
		r = last + 1
	}
	return r
}

// txtOf is the exact string to publish for a record hash.
func txtOf(h [32]byte) string { return ownTXTPrefix + hex.EncodeToString(h[:]) }

// ownOtherStrings lists the other v=oi4 strings found at _openinfra.<name> in DNS: a
// string of another seller in this zone is not this tool's to remove, so it is shown with the
// advice to remove it. A lookup that fails is reported, and does not stop the declaration.
func ownOtherStrings(ctx context.Context, dnsFlag, name, ours string, out io.Writer) {
	server, err := ownDNSServer(dnsFlag)
	if err != nil {
		fmt.Fprintf(out, "DNS: %v\n", err)
		return
	}
	txts, err := ownTXTLookup(ctx, server, name)
	if err != nil {
		fmt.Fprintf(out, "DNS: no answer for _openinfra.%s (%v); check for other strings by hand\n", name, err)
		return
	}
	for _, t := range txts {
		if !strings.HasPrefix(t, ownTXTPrefix) || t == ours {
			continue
		}
		fmt.Fprintf(out, "other string at _openinfra.%s, not this declaration: %q. Remove it unless it is yours.\n", name, t)
	}
}

// ownDeclaration builds and signs one declaration with this key and returns it sealed.
func ownDeclaration(ck *compositesig.PrivateKey, name string, salt [32]byte, lease uint64, port uint16,
	gateway, genesis [32]byte, revision, expiry uint64) ([]byte, [32]byte, error) {
	d := ownname.Declaration{
		FullName: name, Salt: salt, Lease: lease, Port: port, Genesis: genesis,
		Key: ck.PublicKey(), Gateway: gateway, Revision: revision, Expiry: expiry,
	}
	msg, err := d.SignedBytes()
	if err != nil {
		return nil, [32]byte{}, err
	}
	if d.Signature, err = ck.Sign(ownname.DeclarationContext, msg); err != nil {
		return nil, [32]byte{}, err
	}
	if err := d.Verify(); err != nil {
		return nil, [32]byte{}, fmt.Errorf("the signed declaration does not verify: %w", err)
	}
	sealed, err := d.Encode()
	if err != nil {
		return nil, [32]byte{}, err
	}
	h, err := d.RecordHashOf(genesis)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return sealed, h, nil
}

// postOwnDeclaration sends a sealed declaration to the gateway's own-domain intake (POST /v2/ingress).
func postOwnDeclaration(base string, sealed []byte) (int, string, error) {
	if err := checkHTTPSOrLoopback(strings.TrimRight(base, "/")); err != nil {
		return 0, "", errors.New("the intake must be https, or loopback http for tests")
	}
	url := strings.TrimRight(base, "/") + "/v2/ingress"
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(url, "application/octet-stream", bytes.NewReader(sealed))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, gatewayWords(body), nil
}

// gatewayWords is a gateway's answer as this tool prints it: one short line of printable characters. The
// gateway is another party, so its answer must not move the cursor or hide a line of the terminal.
func gatewayWords(body []byte) string {
	var words strings.Builder
	for _, r := range strings.TrimSpace(string(body)) {
		if words.Len() >= 200 {
			break
		}
		if !strconv.IsPrint(r) {
			r = ' '
		}
		words.WriteRune(r)
	}
	return words.String()
}

// ownAnswerOK reports whether the gateway took the declaration.
func ownAnswerOK(status int) bool {
	return status == http.StatusNoContent || status == http.StatusAccepted
}

func parseHex32Flag(name, v string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(v), "0x"))
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%s needs 32 bytes of hex", name)
	}
	copy(out[:], b)
	return out, nil
}

// ownDir is the state directory: --state-dir, else the user's config directory.
func ownDir(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "openinfra", "own-domain"), nil
}

// runOwnDomain is `tenantctl own-domain <declare|resign|withdraw|status>`.
func runOwnDomain(args []string) error {
	if len(args) == 0 {
		return errors.New("own-domain needs a subcommand: declare, resign, withdraw or status")
	}
	switch args[0] {
	case "declare":
		return runOwnDeclare(args[1:], os.Stdout)
	case "resign":
		return runOwnResign(args[1:], os.Stdout)
	case "withdraw":
		return runOwnWithdraw(args[1:], os.Stdout)
	case "withdraw-lease":
		return runOwnWithdrawLease(args[1:], os.Stdout)
	case "status":
		return runOwnStatus(args[1:], os.Stdout)
	}
	return fmt.Errorf("unknown own-domain subcommand %q (declare, resign, withdraw, withdraw-lease, status)", args[0])
}

type ownFlags struct {
	fs           *flag.FlagSet
	wallet       *string
	name         *string
	genesis      *string
	gateway      *string
	intake       *string
	stateDir     *string
	expiry       *uint64
	lease        *uint64
	port         *int
	account      *string
	chain        *string
	trust        *bool
	dryRun       *bool
	dns          *string
	caURI        *string
	caDomain     *string
	allowCAA     *bool
	mailbox      *string
	ingressState *string
}

func newOwnFlags(cmd string) *ownFlags {
	fs := flag.NewFlagSet("own-domain "+cmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return &ownFlags{
		fs:           fs,
		wallet:       fs.String("wallet", "", "the wallet whose composite key signs the declaration"),
		name:         fs.String("name", "", "the full name, canonical (lowercase, at least two labels)"),
		genesis:      fs.String("genesis", "", "the chain's genesis hash, 32 bytes of hex"),
		gateway:      fs.String("gateway", "", "the gateway's account, 32 bytes of hex"),
		intake:       fs.String("intake", "", "the gateway's own-domain intake, as a base URL"),
		stateDir:     fs.String("state-dir", "", "the state directory (default: the user's config directory)"),
		expiry:       fs.Uint64("expiry", 0, "the block the declaration runs to (at most 28800 past the finalized head)"),
		lease:        fs.Uint64("lease", 0, "the lease the name is served through"),
		port:         fs.Int("port", 0, "the container port the lease's record declares (1 to 65535)"),
		account:      fs.String("account", "", "the account, 32 bytes of hex (withdraw without a lease)"),
		chain:        fs.String("chain", "", "the chain's JSON-RPC endpoint, to read the lease and the present key"),
		trust:        fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint whose answers are NOT verified against finalized headers"),
		dryRun:       fs.Bool("dry-run", false, "sign and print, but do not send and do not save"),
		dns:          fs.String("dns", "", "the DNS resolver for the TXT and CAA lookups, host:port (default: the first nameserver in /etc/resolv.conf)"),
		caURI:        fs.String("ca-account-uri", "", "the customer's account URI at the certificate authority (CAA accounturi)"),
		caDomain:     fs.String("ca-domain", "", "the certificate authority's domain, required for the CAA rule (for example letsencrypt.org)"),
		allowCAA:     fs.Bool("allow-unrestricted-caa", false, "go on although the name's CAA records do not restrict issuance to the customer's account"),
		mailbox:      fs.String("mailbox", "", "the lease's mailbox base URL: with it, declare sends a pair (version 1 to the slot, and the name to the gateway)"),
		ingressState: fs.String("ingress-state", "", "the file that keeps the lease's slot records (required with --mailbox)"),
	}
}

// ownAttach opens the chain, reads the lease and checks that the wallet holds its present key.
func ownAttach(ctx context.Context, f *ownFlags, ck *compositesig.PrivateKey, lease uint64) (ownChain, ownLeaseState, error) {
	ch, err := ownChainOpen(*f.chain, *f.trust)
	if err != nil {
		return nil, ownLeaseState{}, err
	}
	ls, err := readOwnLease(ctx, ch, lease)
	if err != nil {
		return nil, ownLeaseState{}, err
	}
	if err := requirePresent(ck, ls); err != nil {
		return nil, ownLeaseState{}, err
	}
	return ch, ls, nil
}

// checkOwnExpiry keeps the declaration inside the head window the gateway accepts.
func checkOwnExpiry(expiry, number uint64) error {
	if expiry <= number || expiry > number+ownHeadWindow {
		return fmt.Errorf("--expiry must be after the finalized head (%d) and at most %d blocks past it", number, ownHeadWindow)
	}
	return nil
}

// runOwnDeclare signs a declaration for a name through one lease, sends it and prints the TXT
// string to publish and the older strings to remove.
// ownNotOpenCode is the exit code of a declare the gateway answered 202 to: nothing is stored, and the
// run goes on once the printed string is published. A script must not read it as done.
const ownNotOpenCode = 8

func runOwnDeclare(args []string, out io.Writer) error {
	f := newOwnFlags("declare")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.wallet == "" || *f.name == "" || *f.lease == 0 || *f.port < 1 || *f.port > 65535 ||
		*f.expiry == 0 || *f.genesis == "" || *f.gateway == "" || *f.chain == "" {
		return errors.New("declare needs --wallet, --name, --lease, --port (1 to 65535), --expiry, --genesis, --gateway and --chain")
	}
	if err := ownname.ValidateFullName(*f.name); err != nil {
		return err
	}
	genesis, err := parseHex32Flag("--genesis", *f.genesis)
	if err != nil {
		return err
	}
	gateway, err := parseHex32Flag("--gateway", *f.gateway)
	if err != nil {
		return err
	}
	ck, err := ownSigner(*f.wallet)
	if err != nil {
		return err
	}
	defer ck.Wipe()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, ls, err := ownAttach(ctx, f, ck, *f.lease)
	if err != nil {
		return err
	}
	if err := checkOwnExpiry(*f.expiry, ls.Number); err != nil {
		return err
	}
	account := hex.EncodeToString(ls.Account[:])
	dir, err := ownDir(*f.stateDir)
	if err != nil {
		return err
	}
	path := ownStatePath(dir, *f.genesis, account)
	st, err := loadOwnState(path, *f.genesis, account)
	if err != nil {
		return err
	}
	nm := st.Names[*f.name]
	if nm == nil {
		var salt [32]byte
		if _, err := rand.Read(salt[:]); err != nil {
			return err
		}
		nm = &ownName{Salt: hex.EncodeToString(salt[:]), Leases: map[string]*ownEntry{}}
		st.Names[*f.name] = nm
		// DN57: the salt is saved before anything is printed, so the string printed now is the one
		// a later run prints again, whether or not the gateway has seen it.
		if err := saveOwnState(path, st); err != nil {
			return err
		}
	}
	saltB, err := parseHex32Flag("the stored salt", nm.Salt)
	if err != nil {
		return err
	}
	var last uint64
	if e := nm.Leases[strconv.FormatUint(*f.lease, 10)]; e != nil {
		last = e.Revision
	}
	if err := ownCAAGate(ctx, f, *f.name, out); err != nil {
		return err
	}
	rev := nextRevision(last, time.Now())
	// A renewal saved for another expiry is finished first: it is rebuilt with its own expiry and
	// revision (the gateway ties the version 2 record to the saved version 1), and this run then ends
	// with ownRenewalFinishedCode, so a script runs again for the new expiry.
	finishing := false
	if *f.mailbox != "" && *f.ingressState != "" {
		saved, pending, err := pendingRenewalFirst(*f.ingressState, *f.lease, hex.EncodeToString(gateway[:]), *f.expiry, ls.Number)
		if err != nil {
			return err
		}
		if pending {
			finishing = true
			*f.expiry = saved.Expiry
			fmt.Fprintf(out, "a renewal for expiry %d is saved: finishing it before a new expiry\n", saved.Expiry)
		}
	}
	sealed, h, err := ownDeclaration(ck, *f.name, saltB, *f.lease, uint16(*f.port), gateway, genesis, rev, *f.expiry)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "publish this TXT string at _openinfra.%s:\n  %s\n", *f.name, txtOf(h))
	ownOtherStrings(ctx, *f.dns, *f.name, txtOf(h), out)
	if *f.dryRun || *f.intake == "" {
		fmt.Fprintln(out, "not sent (--dry-run or no --intake)")
		return nil
	}
	var status int
	var reply string
	if *f.mailbox != "" {
		if *f.ingressState == "" {
			return errors.New("--mailbox needs --ingress-state: the file that keeps the lease's slot records")
		}
		status, reply, err = pairDeclare(ctx, pairInputs{
			intake: *f.intake, lease: *f.lease, head: ls.Number, gateway: gateway, port: uint16(*f.port),
			expiry: *f.expiry, sealed: sealed, statePath: *f.ingressState, mailbox: *f.mailbox,
			chain: ingressChainFlags{wallet: f.wallet, chainRPC: f.chain, trustRPC: f.trust, genesis: &genesisOptions{Explicit: *f.genesis}},
		}, out)
	} else {
		status, reply, err = postOwnDeclaration(*f.intake, sealed)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "gateway answered %d: %s\n", status, reply)
	switch {
	case status == http.StatusNoContent:
		// DN58: only 204 is done. The entry is stored, and the older strings may go.
		lk := strconv.FormatUint(*f.lease, 10)
		nm.Leases[lk] = &ownEntry{
			Lease: *f.lease, Port: uint16(*f.port), Gateway: *f.gateway, Genesis: *f.genesis,
			Key: hex.EncodeToString(ck.PublicKey()[:32]), Revision: rev, Expiry: *f.expiry, H: hex.EncodeToString(h[:]),
		}
		for other, e := range nm.Leases {
			// The record hash has no lease in it, so two leases can share one string.
			// Print a removal only for a string no stored lease of the name still uses.
			if other != lk && !ownStringKept(nm, e.H, other) {
				fmt.Fprintf(out, "the gateway has the new string: remove the older string of lease %s: %s\n", other, ownTXTPrefix+e.H)
			}
		}
		if err := saveOwnState(path, st); err != nil {
			return err
		}
		if finishing {
			return exitCodeError{code: ownRenewalFinishedCode, msg: fmt.Sprintf("the renewal for expiry %d is finished; run again for the new expiry", *f.expiry)}
		}
		return nil
	case status == http.StatusAccepted:
		// DN58: 202 is not open. Nothing is stored, so a later run goes on from the same state.
		fmt.Fprintln(out, "not open yet: publish the string above, then run again. Nothing is stored, and the older string stays.")
		if reply == "" {
			reply = "the gateway gave no reason"
		}
		return exitCodeError{code: ownNotOpenCode, msg: "the declaration is not open yet: " + reply + " (publish the string above if it is not in the DNS, then run again)"}
	}
	return fmt.Errorf("the gateway did not accept the declaration (%d)", status)
}

// runOwnResign re-declares every stored name of the lease that was signed with an older key, with
// the wallet's present key: the same salt, port and gateway, a new revision and the new string.
func runOwnResign(args []string, out io.Writer) error {
	f := newOwnFlags("resign")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.wallet == "" || *f.lease == 0 || *f.genesis == "" || *f.expiry == 0 || *f.chain == "" {
		return errors.New("resign needs --wallet, --lease, --genesis, --expiry and --chain")
	}
	ck, err := ownSigner(*f.wallet)
	if err != nil {
		return err
	}
	defer ck.Wipe()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, ls, err := ownAttach(ctx, f, ck, *f.lease)
	if err != nil {
		return err
	}
	if err := checkOwnExpiry(*f.expiry, ls.Number); err != nil {
		return err
	}
	account := hex.EncodeToString(ls.Account[:])
	dir, err := ownDir(*f.stateDir)
	if err != nil {
		return err
	}
	path := ownStatePath(dir, *f.genesis, account)
	st, err := loadOwnState(path, *f.genesis, account)
	if err != nil {
		return err
	}
	signing := hex.EncodeToString(ck.PublicKey()[:32])
	lk := strconv.FormatUint(*f.lease, 10)
	names := make([]string, 0, len(st.Names))
	for n := range st.Names {
		if *f.name == "" || n == *f.name {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	pending := 0
	for _, name := range names {
		nm := st.Names[name]
		e := nm.Leases[lk]
		if e == nil || e.Key == signing {
			continue
		}
		pending++
		saltB, err := parseHex32Flag("the stored salt", nm.Salt)
		if err != nil {
			return err
		}
		gateway, err := parseHex32Flag("the stored gateway", e.Gateway)
		if err != nil {
			return err
		}
		genesis, err := parseHex32Flag("the stored genesis", e.Genesis)
		if err != nil {
			return err
		}
		if err := ownCAAGate(ctx, f, name, out); err != nil {
			return err
		}
		rev := nextRevision(e.Revision, time.Now())
		sealed, h, err := ownDeclaration(ck, name, saltB, e.Lease, e.Port, gateway, genesis, rev, *f.expiry)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s (lease %s): publish %s\n", name, lk, txtOf(h))
		if *f.dryRun || *f.intake == "" {
			continue
		}
		status, reply, err := postOwnDeclaration(*f.intake, sealed)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "  gateway answered %d: %s\n", status, reply)
		if status == http.StatusAccepted {
			// DN58: 202 is not open; the state keeps the old key, so a later resign goes on.
			fmt.Fprintf(out, "  not open yet: publish the string, then run again\n")
			continue
		}
		if status != http.StatusNoContent {
			return fmt.Errorf("%s: the gateway did not accept the declaration (%d)", name, status)
		}
		// The old string goes only when no other lease of the name still uses it.
		if !ownStringKept(nm, e.H, lk) {
			fmt.Fprintf(out, "  the gateway has the new string: remove %s\n", ownTXTPrefix+e.H)
		} else {
			fmt.Fprintf(out, "  the gateway has the new string; the older one stays, another lease of the name still publishes it\n")
		}
		e.Key = signing
		e.Revision = rev
		e.Expiry = *f.expiry
		e.H = hex.EncodeToString(h[:])
		if err := saveOwnState(path, st); err != nil {
			return err
		}
	}
	if pending == 0 {
		fmt.Fprintln(out, "every stored name of this lease is signed with the present key: nothing to resign")
	}
	return nil
}

// runOwnWithdraw withdraws a name through one lease, or through every lease the state holds for it
// when only --account is given. Each withdrawal is one declaration per lease, signed with the
// present key and expired at once; the gateway then closes the route.
func runOwnWithdraw(args []string, out io.Writer) error {
	f := newOwnFlags("withdraw")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.wallet == "" || *f.name == "" || *f.genesis == "" || *f.chain == "" {
		return errors.New("withdraw needs --wallet, --name, --genesis and --chain, and --lease or --account")
	}
	if err := ownname.ValidateFullName(*f.name); err != nil {
		return err
	}
	if *f.lease == 0 && *f.account == "" {
		return errors.New("withdraw needs --lease, or --account to withdraw every lease of the name")
	}
	ck, err := ownSigner(*f.wallet)
	if err != nil {
		return err
	}
	defer ck.Wipe()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir, err := ownDir(*f.stateDir)
	if err != nil {
		return err
	}
	genesisHex := *f.genesis
	genesis, err := parseHex32Flag("--genesis", genesisHex)
	if err != nil {
		return err
	}
	var ch ownChain
	var account string
	var leases []uint64
	if *f.lease != 0 {
		var ls ownLeaseState
		ch, ls, err = ownAttach(ctx, f, ck, *f.lease)
		if err != nil {
			return err
		}
		account = hex.EncodeToString(ls.Account[:])
		leases = []uint64{*f.lease}
	} else {
		acc, err := parseHex32Flag("--account", *f.account)
		if err != nil {
			return err
		}
		account = hex.EncodeToString(acc[:])
	}
	path := ownStatePath(dir, genesisHex, account)
	st, err := loadOwnState(path, genesisHex, account)
	if err != nil {
		return err
	}
	nm := st.Names[*f.name]
	if *f.lease == 0 {
		if nm == nil {
			return errors.New("nothing to withdraw: the state holds no lease for this name")
		}
		for lk := range nm.Leases {
			n, err := strconv.ParseUint(lk, 10, 64)
			if err != nil {
				return err
			}
			leases = append(leases, n)
		}
		sort.Slice(leases, func(i, j int) bool { return leases[i] < leases[j] })
		if ch == nil {
			if ch, err = ownChainOpen(*f.chain, *f.trust); err != nil {
				return err
			}
		}
	}
	if len(leases) == 0 {
		return errors.New("nothing to withdraw: the state holds no lease for this name")
	}
	var saltB [32]byte
	if nm != nil {
		if saltB, err = parseHex32Flag("the stored salt", nm.Salt); err != nil {
			return err
		}
	}
	skipped := 0
	var unread []uint64
	for _, lease := range leases {
		if *f.lease == 0 {
			ls, err := readOwnLease(ctx, ch, lease)
			if err != nil && errors.Is(err, errOwnLeaseEnded) {
				// DN59: a lease that is over ends its names with it; the others still go.
				fmt.Fprintf(out, "lease %d is not live (%v): skipped, its name ends with it\n", lease, err)
				skipped++
				continue
			}
			if err != nil {
				// The chain could not answer. The lease may still be live, so it is not
				// skipped as over: it stays, the others go on, and the command fails at the end.
				fmt.Fprintf(out, "lease %d: the chain could not be read (%v): not withdrawn\n", lease, err)
				unread = append(unread, lease)
				continue
			}
			if err := requirePresent(ck, ls); err != nil {
				return err
			}
		}
		lk := strconv.FormatUint(lease, 10)
		e := (*ownEntry)(nil)
		if nm != nil {
			e = nm.Leases[lk]
		}
		port := uint16(*f.port)
		gatewayB, err := parseHex32Flag("--gateway", *f.gateway)
		var last uint64
		if e != nil {
			port = e.Port
			last = e.Revision
			if gatewayB, err = parseHex32Flag("the stored gateway", e.Gateway); err != nil {
				return err
			}
		} else if err != nil {
			return fmt.Errorf("lease %s is not in the state: --gateway and --port are needed", lk)
		}
		rev := nextRevision(last, time.Now())
		sealed, _, err := ownDeclaration(ck, *f.name, saltB, lease, port, gatewayB, genesis, rev, 1)
		if err != nil {
			return err
		}
		if *f.dryRun || *f.intake == "" {
			fmt.Fprintf(out, "lease %d: withdrawal signed, not sent\n", lease)
			continue
		}
		status, reply, err := postOwnDeclaration(*f.intake, sealed)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "lease %d: gateway answered %d: %s\n", lease, status, reply)
		// Only a closed name or a name that was not held lets the entry go. Any other answer may leave the
		// name open or bring it back, so the entry stays and the command fails.
		if !(status == http.StatusAccepted && (reply == "withdrawn" || reply == "nothing held")) {
			fmt.Fprintf(out, "lease %d: the name may still be open: the entry is kept; leave its record in the zone until the name is closed\n", lease)
			// A 409 has other reasons too (the lease, the key or the gateway): only this one is helped by a rerun.
			if status == http.StatusConflict && strings.Contains(reply, "later revision") {
				fmt.Fprintf(out, "lease %d: run the withdrawal again, it takes a later revision\n", lease)
			}
			return fmt.Errorf("lease %d: the gateway did not close the name (%d)", lease, status)
		}
		// The string comes from the stored entry: it was signed with the key and the salt of that time, which
		// this withdrawal does not have to share. It goes with the entry, so it is printed first.
		switch {
		case e == nil:
			fmt.Fprintf(out, "lease %d: this computer does not know the record of the name: remove its %s... string from the zone if no other lease uses it\n", lease, ownTXTPrefix)
		case !ownStringKept(nm, e.H, lk):
			fmt.Fprintf(out, "lease %d: remove this string from the zone: %s%s\n", lease, ownTXTPrefix, e.H)
		}
		if nm != nil {
			delete(nm.Leases, lk)
			if len(nm.Leases) == 0 {
				delete(st.Names, *f.name)
			}
			if err := saveOwnState(path, st); err != nil {
				return err
			}
		}
	}
	if skipped > 0 {
		fmt.Fprintf(out, "%d lease(s) skipped: not live on chain\n", skipped)
	}
	if len(unread) > 0 {
		return fmt.Errorf("lease(s) %v not withdrawn: the chain could not be read; run again when it answers", unread)
	}
	return nil
}

// runOwnStatus shows the stored names of the chain, the lease's state on chain when --lease is given,
// and the TXT strings that DNS shows. The gateway has no status read yet, so its answer is not shown.
func runOwnStatus(args []string, out io.Writer) error {
	f := newOwnFlags("status")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.intake != "" {
		return runOwnGatewayStatus(f, out)
	}
	if *f.genesis == "" {
		return errors.New("status needs --genesis")
	}
	dir, err := ownDir(*f.stateDir)
	if err != nil {
		return err
	}
	var paths []string
	if *f.account != "" {
		acc, err := parseHex32Flag("--account", *f.account)
		if err != nil {
			return err
		}
		paths = []string{ownStatePath(dir, *f.genesis, hex.EncodeToString(acc[:]))}
	} else {
		paths, _ = filepath.Glob(filepath.Join(dir, canonicalGenesisHex(*f.genesis)+"-*.json"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if *f.lease != 0 && *f.chain != "" {
		ch, err := ownChainOpen(*f.chain, *f.trust)
		if err != nil {
			return err
		}
		ls, err := readOwnLease(ctx, ch, *f.lease)
		if err != nil {
			fmt.Fprintf(out, "chain: %v\n", err)
		} else {
			fmt.Fprintf(out, "chain: lease %d is live for account %s, present key %s\n", *f.lease,
				hex.EncodeToString(ls.Account[:]), hex.EncodeToString(ls.Present[:]))
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(out, "no own-domain state for this chain: nothing is declared from this tool")
	}
	for _, p := range paths {
		account := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), canonicalGenesisHex(*f.genesis)+"-"), ".json")
		st, err := loadOwnState(p, *f.genesis, account)
		if err != nil {
			return err
		}
		names := make([]string, 0, len(st.Names))
		for n := range st.Names {
			if *f.name == "" || n == *f.name {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(out, "%s (account %s)\n", n, account)
			lks := make([]string, 0, len(st.Names[n].Leases))
			for lk := range st.Names[n].Leases {
				lks = append(lks, lk)
			}
			sort.Strings(lks)
			for _, lk := range lks {
				e := st.Names[n].Leases[lk]
				fmt.Fprintf(out, "  lease %s: port %d, revision %d, expiry %d, string %s\n", lk, e.Port, e.Revision, e.Expiry, ownTXTPrefix+e.H)
			}
			server, err := ownDNSServer(*f.dns)
			if err != nil {
				fmt.Fprintf(out, "  DNS: %v\n", err)
				continue
			}
			txts, err := ownTXTLookup(ctx, server, n)
			if err != nil {
				fmt.Fprintf(out, "  DNS: no answer for _openinfra.%s (%v)\n", n, err)
				continue
			}
			for _, s := range txts {
				fmt.Fprintf(out, "  DNS string: %s\n", s)
			}
		}
	}
	return nil
}
