package main

// tenantctl ingress: the tenant's signed declaration of public ingress for one lease
// (ADR-069 Amendment 2 §2). A declaration is signed by the lease's consumer (the wallet)
// and given to ONE gateway's intake (POST /v1/ingress). The port is the container port C;
// the port rules of Amendment 5 (LH12) are not yet in code and are not changed here.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// ingressFile is the declaration as the gateway intake reads it (same field names).
type ingressFile struct {
	Label        string `json:"label"`
	Suffix       string `json:"suffix"`
	Lease        uint64 `json:"lease"`
	Port         uint16 `json:"port"`
	Genesis      string `json:"genesis"`
	Account      string `json:"account"`
	Gateway      string `json:"gateway"`
	Revision     uint64 `json:"revision"`
	Expiry       uint64 `json:"expiry"`
	CompositeKey string `json:"composite_key"`
	Signature    string `json:"signature"`
}

func runIngress(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: tenantctl ingress declare|show|withdraw ...")
	}
	switch args[0] {
	// The tenant's commands go through the lease's mailbox slots (ADR-069 Amendment 5, 3a).
	case "declare":
		return runIngressPublish(args[1:])
	case "withdraw":
		return runIngressUnpublish(args[1:])
	case "show":
		return runIngressShowCommand(args[1:])
	case "publish":
		return runIngressPublish(args[1:])
	case "slots":
		return runIngressSlots(args[1:])
	case "unpublish":
		return runIngressUnpublish(args[1:])
	// The gateway intake path (ADR-069 Amendment 2), kept until the gateway stops reading it.
	case "intake-declare":
		return runIngressDeclare(args[1:], false)
	case "intake-withdraw":
		return runIngressDeclare(args[1:], true)
	}
	return fmt.Errorf("unknown ingress subcommand %q (declare, show, withdraw; slots, publish and unpublish for debugging)", args[0])
}

// runIngressDeclare signs a declaration and posts it to the gateway's intake. A withdrawal
// is a higher revision with an expiry at or below the current head, so the gateway records
// it and stops the route.
func runIngressDeclare(args []string, withdraw bool) error {
	name := "tenantctl ingress declare"
	if withdraw {
		name = "tenantctl ingress withdraw"
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	walletPath := flags.String("wallet", "", "the tenant's wallet (the lease's consumer signs the declaration)")
	intake := flags.String("intake", "", "the gateway's intake base URL, loopback or https (e.g. http://127.0.0.1:8090)")
	out := flags.String("out", "", "where to write the signed declaration (JSON)")
	from := flags.String("from", "", "withdraw only: the declaration file this withdrawal replaces")
	gatewayHex := flags.String("gateway", "", "declare only: the gateway's account (64 hex)")
	genesisHex := flags.String("genesis", "", "declare only: the chain's genesis hash (64 hex)")
	lease := flags.Uint64("lease", 0, "declare only: the lease id")
	label := flags.String("label", "", "declare only: the route label (lowercase, hyphens, no xn-- form)")
	port := flags.Uint("port", 0, "declare only: the container port C")
	revision := flags.Uint64("revision", 0, "the revision, above any earlier one for this lease and gateway")
	expiry := flags.Uint64("expiry", 0, "the expiry block; for a withdrawal, at or below the current finalized head")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *intake == "" || *out == "" || *revision == 0 || *expiry == 0 {
		return fmt.Errorf("usage: %s --wallet <seed-file> --intake <url> --out <file> --revision <n> --expiry <block> (declare: --gateway --genesis --lease --label --port; withdraw: --from <file>)", name)
	}
	var d gateway.IngressDeclaration
	if withdraw {
		if *from == "" {
			return errors.New("a withdrawal needs --from <the declaration it replaces>")
		}
		prev, err := readIngressFile(*from)
		if err != nil {
			return err
		}
		d = prev
	} else {
		g, err := ingressHex32(*gatewayHex)
		if err != nil {
			return fmt.Errorf("--gateway: %w", err)
		}
		gn, err := ingressHex32(*genesisHex)
		if err != nil {
			return fmt.Errorf("--genesis: %w", err)
		}
		if *lease == 0 || *label == "" || *port == 0 || *port > 65535 {
			return errors.New("declare needs --lease, --label and --port (1 to 65535)")
		}
		d = gateway.IngressDeclaration{Label: *label, Lease: *lease, Port: uint16(*port), Genesis: gn, Gateway: g}
	}
	d.Revision = *revision
	d.Expiry = *expiry
	ck, err := loadWalletComposite(*walletPath)
	if err != nil {
		return err
	}
	defer ck.Wipe()
	signed, err := gateway.Sign(ck, d)
	if err != nil {
		return err
	}
	if err := gateway.VerifyDeclaration(signed); err != nil {
		return fmt.Errorf("the signed declaration does not verify: %w", err)
	}
	body, err := encodeIngressFile(signed)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, body, 0o600); err != nil {
		return err
	}
	status, reply, err := postIngress(*intake, body)
	if err != nil {
		return err
	}
	fmt.Printf("declaration written to %s (revision %d, expiry %d)\n", *out, signed.Revision, signed.Expiry)
	fmt.Printf("gateway answered %d: %s\n", status, meaningOf(status, reply))
	switch status {
	case http.StatusNoContent, http.StatusAccepted:
		return nil
	}
	return fmt.Errorf("the gateway did not accept the declaration (%d)", status)
}

// runIngressShow reads a declaration file and checks its signature and binding offline.
func runIngressShow(args []string) error {
	flags := flag.NewFlagSet("tenantctl ingress show", flag.ContinueOnError)
	file := flags.String("file", "", "the declaration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("usage: tenantctl ingress show --file <declaration>")
	}
	d, err := readIngressFile(*file)
	if err != nil {
		return err
	}
	if err := gateway.VerifyDeclaration(d); err != nil {
		return fmt.Errorf("the declaration does not verify: %w", err)
	}
	fmt.Printf("label:    %s\nlease:    %d\nport:     %d (container)\naccount:  %x\ngateway:  %x\nrevision: %d\nexpiry:   %d\n",
		d.Label, d.Lease, d.Port, d.Account, d.Gateway, d.Revision, d.Expiry)
	return nil
}

func meaningOf(status int, reply string) string {
	switch status {
	case http.StatusNoContent:
		return "accepted and open"
	case http.StatusAccepted:
		return "accepted and recorded, not open (withdrawn, expired or the lease is not Active)"
	case http.StatusConflict:
		return "refused"
	case http.StatusServiceUnavailable:
		return "not decided, retry later"
	}
	return strings.TrimSpace(reply)
}

func postIngress(base string, body []byte) (int, string, error) {
	base = strings.TrimRight(base, "/")
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://127.0.0.1") && !strings.HasPrefix(base, "http://localhost") {
		return 0, "", errors.New("the intake must be https, or loopback http for tests")
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(base+"/v1/ingress", "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return resp.StatusCode, string(reply), nil
}

func readIngressFile(path string) (gateway.IngressDeclaration, error) {
	var zero gateway.IngressDeclaration
	raw, err := os.ReadFile(path)
	if err != nil {
		return zero, err
	}
	var f ingressFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return zero, fmt.Errorf("declaration file: %w", err)
	}
	return declarationFromFile(f)
}

// declarationFromFile converts the file form of a declaration back to the signed record.
func declarationFromFile(f ingressFile) (gateway.IngressDeclaration, error) {
	var zero gateway.IngressDeclaration
	var d gateway.IngressDeclaration
	var err error
	d.Label, d.Lease, d.Port, d.Revision, d.Expiry = f.Label, f.Lease, f.Port, f.Revision, f.Expiry
	if d.Genesis, err = ingressHex32(f.Genesis); err != nil {
		return zero, err
	}
	if d.Account, err = ingressHex32(f.Account); err != nil {
		return zero, err
	}
	if d.Gateway, err = ingressHex32(f.Gateway); err != nil {
		return zero, err
	}
	suffix, err := hex.DecodeString(f.Suffix)
	if err != nil || len(suffix) != len(d.Suffix) {
		return zero, errors.New("declaration file: suffix")
	}
	copy(d.Suffix[:], suffix)
	if d.CompositeKey, err = hex.DecodeString(f.CompositeKey); err != nil {
		return zero, errors.New("declaration file: composite_key")
	}
	if d.Signature, err = hex.DecodeString(f.Signature); err != nil {
		return zero, errors.New("declaration file: signature")
	}
	return d, nil
}

func encodeIngressFile(d gateway.IngressDeclaration) ([]byte, error) {
	return json.MarshalIndent(ingressFileOf(d), "", "  ")
}

// ingressFileOf is the file form of a signed declaration.
func ingressFileOf(d gateway.IngressDeclaration) ingressFile {
	return ingressFile{
		Label: d.Label, Suffix: hex.EncodeToString(d.Suffix[:]), Lease: d.Lease, Port: d.Port,
		Genesis: hex.EncodeToString(d.Genesis[:]), Account: hex.EncodeToString(d.Account[:]),
		Gateway: hex.EncodeToString(d.Gateway[:]), Revision: d.Revision, Expiry: d.Expiry,
		CompositeKey: hex.EncodeToString(d.CompositeKey), Signature: hex.EncodeToString(d.Signature),
	}
}

func ingressHex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 32 {
		return out, errors.New("expected 32 bytes of hex")
	}
	copy(out[:], b)
	return out, nil
}
