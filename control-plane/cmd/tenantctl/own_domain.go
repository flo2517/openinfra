package main

// The tenant's own-domain names (ADR-082 Amendment 1): declare, resign, withdraw and status.
//
// The declaration is signed with the wallet's composite key, the same way every other composite
// signature of this tool is made (loadWalletComposite): no new secret is kept. The account is the
// Ed25519 half of that key (DN30). The tool keeps one state file per chain and account, mode 0600,
// written atomically. It holds nothing secret; a customer who loses it can still withdraw a name
// when the name and the lease are given, because the revision is the larger of the current time
// and the last stored one plus one.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/ownname"
)

// ownTXTPrefix is the string a record holds in the TXT set of _openinfra.<name> (ADR-082 Amendment 1).
const ownTXTPrefix = "v=oi4 h="

// ownHeadWindow is the longest a declaration may run past the head (ADR-082 Amendment 1).
const ownHeadWindow = 28800

// ownEntry is one lease's declaration for a name, as last accepted or sent.
type ownEntry struct {
	Lease    uint64 `json:"lease"`
	Port     uint16 `json:"port"`
	Gateway  string `json:"gateway"`
	Genesis  string `json:"genesis"`
	Key      string `json:"key"` // the Ed25519 half the declaration was signed with
	Revision uint64 `json:"revision"`
	Expiry   uint64 `json:"expiry"`
	H        string `json:"h"` // the record hash, hex
}

// ownName is one name: its salt and its lease entries.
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

// ownStatePath is where the state of one chain and account is kept.
func ownStatePath(dir, genesis, account string) string {
	return filepath.Join(dir, genesis+"-"+account+".json")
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

// saveOwnState writes the state atomically, mode 0600: a temporary file, then a rename.
func saveOwnState(path string, st *ownState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".own-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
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

// ownDeclaration builds and signs one declaration for this key.
func ownDeclaration(ck *compositesig.PrivateKey, name string, salt [32]byte, lease uint64, port uint16,
	gateway, genesis [32]byte, revision, expiry uint64) (ownname.Declaration, []byte, [32]byte, error) {
	d := ownname.Declaration{
		FullName: name, Salt: salt, Lease: lease, Port: port, Genesis: genesis,
		Key: ck.PublicKey(), Gateway: gateway, Revision: revision, Expiry: expiry,
	}
	msg, err := d.SignedBytes()
	if err != nil {
		return d, nil, [32]byte{}, err
	}
	d.Signature, err = ck.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		return d, nil, [32]byte{}, err
	}
	if err := d.Verify(); err != nil {
		return d, nil, [32]byte{}, fmt.Errorf("the signed declaration does not verify: %w", err)
	}
	sealed, err := d.Encode()
	if err != nil {
		return d, nil, [32]byte{}, err
	}
	h, err := d.RecordHashOf(genesis)
	if err != nil {
		return d, nil, [32]byte{}, err
	}
	return d, sealed, h, nil
}

// postOwnDeclaration sends a sealed declaration to the gateway's own-domain intake.
func postOwnDeclaration(base string, sealed []byte) (int, string, error) {
	url := strings.TrimRight(base, "/") + "/v2/ingress"
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(url, "application/octet-stream", strings.NewReader(string(sealed)))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, strings.TrimSpace(string(body)), nil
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

// ownSigner loads the wallet's composite key. It is a variable so tests can use a key of their own.
var ownSigner = func(walletPath string) (*compositesig.PrivateKey, error) {
	return loadWalletComposite(walletPath)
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
	case "status":
		return runOwnStatus(args[1:], os.Stdout)
	}
	return fmt.Errorf("unknown own-domain subcommand %q (declare, resign, withdraw, status)", args[0])
}

type ownFlags struct {
	fs       *flag.FlagSet
	wallet   *string
	name     *string
	genesis  *string
	gateway  *string
	intake   *string
	stateDir *string
	expiry   *uint64
	lease    *uint64
	port     *int
	dryRun   *bool
}

func newOwnFlags(cmd string) *ownFlags {
	fs := flag.NewFlagSet("own-domain "+cmd, flag.ContinueOnError)
	return &ownFlags{
		fs:       fs,
		wallet:   fs.String("wallet", "", "the owner's wallet: its composite key signs the declaration"),
		name:     fs.String("name", "", "the full name, canonical (lowercase, at least two labels)"),
		genesis:  fs.String("genesis", "", "the chain's genesis hash, 32 bytes of hex"),
		gateway:  fs.String("gateway", "", "the gateway's account, 32 bytes of hex"),
		intake:   fs.String("intake", "", "the gateway's own-domain intake, as a base URL"),
		stateDir: fs.String("state-dir", "", "the state directory (default: the user's config directory)"),
		expiry:   fs.Uint64("expiry", 0, "the block the declaration runs to (at most 28800 past the head)"),
		lease:    fs.Uint64("lease", 0, "the lease the name is served through"),
		port:     fs.Int("port", 0, "the container port the lease's record declares (1 to 65535)"),
		dryRun:   fs.Bool("dry-run", false, "sign and print, but do not send"),
	}
}

// runOwnDeclare signs a declaration for a name through one lease, sends it, and prints the TXT
// string to publish and the older strings of this name to remove.
func runOwnDeclare(args []string, out io.Writer) error {
	f := newOwnFlags("declare")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.wallet == "" || *f.name == "" || *f.lease == 0 || *f.port < 1 || *f.port > 65535 || *f.expiry == 0 {
		return errors.New("declare needs --wallet, --name, --lease, --port (1 to 65535), --expiry and --genesis and --gateway")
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
	account := hex.EncodeToString(ck.PublicKey()[:32])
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
	}
	saltB, err := parseHex32Flag("the stored salt", nm.Salt)
	if err != nil {
		return err
	}
	var last uint64
	if e := nm.Leases[strconv.FormatUint(*f.lease, 10)]; e != nil {
		last = e.Revision
	}
	rev := nextRevision(last, time.Now())
	d, sealed, h, err := ownDeclaration(ck, *f.name, saltB, *f.lease, uint16(*f.port), gateway, genesis, rev, *f.expiry)
	if err != nil {
		return err
	}
	_ = d
	fmt.Fprintf(out, "publish this TXT string at _openinfra.%s:\n  %s\n", *f.name, txtOf(h))
	for lk, e := range nm.Leases {
		if e.H != hex.EncodeToString(h[:]) {
			fmt.Fprintf(out, "after the gateway accepts it, remove the older string of lease %s: %s\n", lk, ownTXTPrefix+e.H)
		}
	}
	fmt.Fprintln(out, "CAA: this tool does not check the CAA record yet; check it before the name is relied on.")
	if *f.dryRun || *f.intake == "" {
		fmt.Fprintln(out, "not sent (--dry-run or no --intake)")
		return nil
	}
	status, reply, err := postOwnDeclaration(*f.intake, sealed)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "gateway answered %d: %s\n", status, reply)
	if !ownAnswerOK(status) {
		return fmt.Errorf("the gateway did not accept the declaration (%d)", status)
	}
	nm.Leases[strconv.FormatUint(*f.lease, 10)] = &ownEntry{
		Lease: *f.lease, Port: uint16(*f.port), Gateway: *f.gateway, Genesis: *f.genesis,
		Key: account, Revision: rev, Expiry: *f.expiry, H: hex.EncodeToString(h[:]),
	}
	return saveOwnState(path, st)
}

// runOwnResign re-declares every name whose stored declaration was signed with an older key, with
// the wallet's present key: the same salt, lease and port, a new revision, and the new string.
func runOwnResign(args []string, out io.Writer) error {
	f := newOwnFlags("resign")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.wallet == "" || *f.genesis == "" || *f.expiry == 0 {
		return errors.New("resign needs --wallet, --genesis and --expiry")
	}
	ck, err := ownSigner(*f.wallet)
	if err != nil {
		return err
	}
	defer ck.Wipe()
	account := hex.EncodeToString(ck.PublicKey()[:32])
	dir, err := ownDir(*f.stateDir)
	if err != nil {
		return err
	}
	path := ownStatePath(dir, *f.genesis, account)
	st, err := loadOwnState(path, *f.genesis, account)
	if err != nil {
		return err
	}
	pending := 0
	for name, nm := range st.Names {
		if *f.name != "" && name != *f.name {
			continue
		}
		saltB, err := parseHex32Flag("the stored salt", nm.Salt)
		if err != nil {
			return err
		}
		for lk, e := range nm.Leases {
			if e.Key == hex.EncodeToString(ck.PublicKey()[:32]) {
				continue
			}
			pending++
			gateway, err := parseHex32Flag("the stored gateway", e.Gateway)
			if err != nil {
				return err
			}
			genesis, err := parseHex32Flag("the stored genesis", e.Genesis)
			if err != nil {
				return err
			}
			rev := nextRevision(e.Revision, time.Now())
			_, sealed, h, err := ownDeclaration(ck, name, saltB, e.Lease, e.Port, gateway, genesis, rev, *f.expiry)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "%s (lease %s): publish %s, then remove %s\n", name, lk, txtOf(h), ownTXTPrefix+e.H)
			if *f.dryRun || *f.intake == "" {
				continue
			}
			status, reply, err := postOwnDeclaration(*f.intake, sealed)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "  gateway answered %d: %s\n", status, reply)
			if !ownAnswerOK(status) {
				return fmt.Errorf("%s: the gateway did not accept the declaration (%d)", name, status)
			}
			e.Key = account
			e.Revision = rev
			e.Expiry = *f.expiry
			e.H = hex.EncodeToString(h[:])
			if err := saveOwnState(path, st); err != nil {
				return err
			}
		}
	}
	if pending == 0 {
		fmt.Fprintln(out, "every stored name is signed with the present key: nothing to resign")
	}
	return nil
}

// runOwnWithdraw withdraws a name through one lease, or every lease the state knows for the name.
// Each withdrawal is one declaration per lease, signed with the present key and expired at once.
func runOwnWithdraw(args []string, out io.Writer) error {
	f := newOwnFlags("withdraw")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.wallet == "" || *f.name == "" || *f.genesis == "" {
		return errors.New("withdraw needs --wallet, --name and --genesis")
	}
	if err := ownname.ValidateFullName(*f.name); err != nil {
		return err
	}
	genesis, err := parseHex32Flag("--genesis", *f.genesis)
	if err != nil {
		return err
	}
	ck, err := ownSigner(*f.wallet)
	if err != nil {
		return err
	}
	defer ck.Wipe()
	account := hex.EncodeToString(ck.PublicKey()[:32])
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
	type target struct {
		lease    uint64
		port     uint16
		gateway  [32]byte
		revision uint64
	}
	var targets []target
	if *f.lease != 0 {
		t := target{lease: *f.lease, port: uint16(*f.port)}
		if e := nm; e != nil {
			if le := e.Leases[strconv.FormatUint(*f.lease, 10)]; le != nil {
				t.port = le.Port
				t.revision = le.Revision
				if t.gateway, err = parseHex32Flag("the stored gateway", le.Gateway); err != nil {
					return err
				}
			}
		}
		if t.gateway == ([32]byte{}) {
			if t.gateway, err = parseHex32Flag("--gateway", *f.gateway); err != nil {
				return errors.New("withdraw needs --gateway for a lease the state does not hold")
			}
		}
		targets = append(targets, t)
	} else if nm != nil {
		for _, le := range nm.Leases {
			g, err := parseHex32Flag("the stored gateway", le.Gateway)
			if err != nil {
				return err
			}
			targets = append(targets, target{lease: le.Lease, port: le.Port, gateway: g, revision: le.Revision})
		}
		sort.Slice(targets, func(i, j int) bool { return targets[i].lease < targets[j].lease })
	}
	if len(targets) == 0 {
		return errors.New("nothing to withdraw: no --lease, and the state holds no lease for this name")
	}
	saltB := [32]byte{}
	if nm != nil {
		if saltB, err = parseHex32Flag("the stored salt", nm.Salt); err != nil {
			return err
		}
	}
	for _, t := range targets {
		rev := nextRevision(t.revision, time.Now())
		_, sealed, _, err := ownDeclaration(ck, *f.name, saltB, t.lease, t.port, t.gateway, genesis, rev, 1)
		if err != nil {
			return err
		}
		if *f.dryRun || *f.intake == "" {
			fmt.Fprintf(out, "lease %d: withdrawal signed, not sent\n", t.lease)
			continue
		}
		status, reply, err := postOwnDeclaration(*f.intake, sealed)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "lease %d: gateway answered %d: %s\n", t.lease, status, reply)
		if !ownAnswerOK(status) {
			return fmt.Errorf("lease %d: the gateway did not accept the withdrawal (%d)", t.lease, status)
		}
		if nm != nil {
			delete(nm.Leases, strconv.FormatUint(t.lease, 10))
		}
	}
	if nm != nil && len(nm.Leases) == 0 {
		delete(st.Names, *f.name)
	}
	if *f.dryRun || *f.intake == "" {
		return nil
	}
	return saveOwnState(path, st)
}

// runOwnStatus shows what is stored and what the public DNS says. The gateway has no status read yet,
// so its answer is not shown.
func runOwnStatus(args []string, out io.Writer) error {
	f := newOwnFlags("status")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.genesis == "" {
		return errors.New("status needs --genesis")
	}
	dir, err := ownDir(*f.stateDir)
	if err != nil {
		return err
	}
	var paths []string
	account := ""
	var present string
	if *f.wallet != "" {
		ck, err := ownSigner(*f.wallet)
		if err != nil {
			return err
		}
		defer ck.Wipe()
		account = hex.EncodeToString(ck.PublicKey()[:32])
		present = hex.EncodeToString(ck.PublicKey()[:32])
		paths = []string{ownStatePath(dir, *f.genesis, account)}
	} else {
		matches, _ := filepath.Glob(filepath.Join(dir, *f.genesis+"-*.json"))
		paths = matches
	}
	if len(paths) == 0 {
		fmt.Fprintln(out, "no own-domain state for this chain: nothing is declared from this tool")
	}
	for _, p := range paths {
		st, err := loadOwnState(p, *f.genesis, account)
		if err != nil {
			return err
		}
		if account == "" {
			st.Account = strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), *f.genesis+"-"), ".json")
		}
		names := make([]string, 0, len(st.Names))
		for n := range st.Names {
			if *f.name == "" || n == *f.name {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(out, "%s (account %s)\n", n, st.Account)
			for lk, e := range st.Names[n].Leases {
				stale := present != "" && e.Key != present
				note := ""
				if stale {
					note = " (signed with an older key: resign)"
				}
				fmt.Fprintf(out, "  lease %s: port %d, revision %d, expiry %d, string %s%s\n", lk, e.Port, e.Revision, e.Expiry, ownTXTPrefix+e.H, note)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			txts, err := net.DefaultResolver.LookupTXT(ctx, "_openinfra."+n)
			cancel()
			if err != nil {
				fmt.Fprintf(out, "  DNS: no TXT answer for _openinfra.%s (%v)\n", n, err)
				continue
			}
			for _, s := range txts {
				fmt.Fprintf(out, "  DNS string: %s\n", s)
			}
		}
	}
	return nil
}
