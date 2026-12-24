// Command gwtool is test tooling for suite 82 (not a runtime binary). It must sit under
// control-plane/ because it imports internal packages.
//
//	gwtool register <rpc> <gateway-key.pem> <transport-public.bin> <endpoint>
//	gwtool read <rpc> <mailbox-url> <ca.crt> <transport-key.pem> <gateway-account-hex> <provider-account-hex> <lease> [block-offset]
//	gwtool probe <rpc> <mailbox-url> <ca.crt> <transport-key.pem> <gateway-account-hex> <lease> [block-offset]
//
// probe makes the same signed GET and prints the HTTP status and the body, whatever they are,
// so that two refusals can be compared (no leak of which check refused).
//
// read is a registered gateway's signed GET through the real client. It verifies the record
// with gateway.VerifyLeaseRecord (provider signature, lease, genesis, shape, time), then checks
// that a copy with one byte changed is refused. It exits 0 only if both hold.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/pki"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "register":
		err = register(os.Args[2:])
	case "read":
		err = read(os.Args[2:])
	case "probe":
		err = probe(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gwtool:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: gwtool register|read ... (see the package comment)")
	os.Exit(2)
}

func register(a []string) error {
	if len(a) != 4 {
		usage()
	}
	raw, err := os.ReadFile(a[2])
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("transport public key must be 32 raw bytes")
	}
	var tk [32]byte
	copy(tk[:], raw)
	call, err := blockchainbridge.EncodeGatewayRegisterCall([]byte(a[3]), tk)
	if err != nil {
		return err
	}
	chain, err := blockchainbridge.NewRPCClient(a[0], &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	reg, err := blockchainbridge.NewRegistrarFromPKCS8File(chain, a[1])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	inc, err := reg.SubmitCallAndWait(ctx, call)
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	fmt.Printf("gateway registered at block %d\n", inc.Block)
	return nil
}

func rpc(url, method string, params ...any) (json.RawMessage, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  any             `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if out.Error != nil {
		return nil, fmt.Errorf("%s: %v", method, out.Error)
	}
	return out.Result, nil
}

func hex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("expected 32 bytes of hex, got %q", s)
	}
	copy(out[:], b)
	return out, nil
}

func read(a []string) error {
	if len(a) != 7 && len(a) != 8 {
		usage()
	}
	lease, err := strconv.ParseUint(a[6], 10, 64)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(a[2])
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return fmt.Errorf("bad CA file")
	}
	pemRaw, err := os.ReadFile(a[3])
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(pemRaw)
	if blk == nil {
		return fmt.Errorf("transport key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return fmt.Errorf("transport key is not ed25519")
	}
	account, err := hex32(a[4])
	if err != nil {
		return err
	}
	provider, err := hex32(a[5])
	if err != nil {
		return err
	}
	chain, err := blockchainbridge.NewRPCClient(a[0], &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	gh, err := rpc(a[0], "chain_getBlockHash", 0)
	if err != nil {
		return err
	}
	var genesis [32]byte
	if genesis, err = hex32(strings.TrimPrefix(strings.Trim(string(gh), "\""), "0x")); err != nil {
		return err
	}
	fh, err := rpc(a[0], "chain_getFinalizedHead")
	if err != nil {
		return err
	}
	raw, err := rpc(a[0], "chain_getHeader", strings.Trim(string(fh), "\""))
	if err != nil {
		return err
	}
	var hdr struct {
		Number string `json:"number"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return err
	}
	block, err := strconv.ParseUint(strings.TrimPrefix(hdr.Number, "0x"), 16, 64)
	if err != nil {
		return err
	}
	if len(a) == 8 {
		// An optional block offset from the finalized head, e.g. -100 (a request outside the window).
		delta, err := strconv.ParseInt(a[7], 10, 64)
		if err != nil {
			return err
		}
		block = uint64(int64(block) + delta)
	}
	// The present key is Keys::CurrentKey at the finalized head, or the account when no key
	// was ever rotated (ADR-049 Amendment 6). A value of the wrong length is an error.
	finalized := strings.Trim(string(fh), "\"")
	current, found, err := chain.Storage(context.Background(),
		blockchainbridge.MapStorageKey("Keys", "CurrentKey", provider[:]), finalized)
	if err != nil {
		return fmt.Errorf("read Keys.CurrentKey: %w", err)
	}
	presentKey := provider
	if found {
		if len(current) != ed25519.PublicKeySize {
			return fmt.Errorf("Keys.CurrentKey is %d bytes", len(current))
		}
		copy(presentKey[:], current)
	}
	present := ed25519.PublicKey(presentKey[:])
	fmt.Printf("present key: %x (rotated: %v)\n", presentKey, found)
	now := time.Now()
	verify := func(wire []byte) (uint64, bool) {
		r, err := gateway.VerifyLeaseRecord(wire, genesis, provider, lease, present, now)
		if err != nil {
			return 0, false
		}
		return r.SignedAt, true
	}
	client := gateway.LeaseRecordClient{
		HTTP: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: pki.CurvePreferences()}}},
		Key:       key,
		Account:   account,
		Genesis:   genesis,
		Mailboxes: []string{gateway.NormalMailbox(a[1])},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	wire, err := client.Fetch(ctx, lease, block, verify)
	if err != nil {
		return fmt.Errorf("signed read refused: %w", err)
	}
	rec, err := gateway.VerifyLeaseRecord(wire, genesis, provider, lease, present, now)
	if err != nil {
		return fmt.Errorf("the served record does not verify: %w", err)
	}
	fmt.Printf("record verified: lease %d, signed_at %d, %d bytes\n", lease, rec.SignedAt, len(wire))

	tampered := append([]byte(nil), wire...)
	tampered[len(tampered)/3] ^= 0x01
	if _, err := gateway.VerifyLeaseRecord(tampered, genesis, provider, lease, present, now); err == nil {
		return fmt.Errorf("a record with one changed byte was accepted")
	}
	fmt.Println("changed copy refused: ok")
	return nil
}

// probe prints the mailbox's status and body for one signed GET. It exits 0 whatever the answer.
func probe(a []string) error {
	if len(a) != 6 && len(a) != 7 {
		usage()
	}
	lease, err := strconv.ParseUint(a[5], 10, 64)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(a[2])
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return fmt.Errorf("bad CA file")
	}
	pemRaw, err := os.ReadFile(a[3])
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(pemRaw)
	if blk == nil {
		return fmt.Errorf("transport key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return fmt.Errorf("transport key is not ed25519")
	}
	account, err := hex32(a[4])
	if err != nil {
		return err
	}
	gh, err := rpc(a[0], "chain_getBlockHash", 0)
	if err != nil {
		return err
	}
	genesis, err := hex32(strings.TrimPrefix(strings.Trim(string(gh), "\""), "0x"))
	if err != nil {
		return err
	}
	fh, err := rpc(a[0], "chain_getFinalizedHead")
	if err != nil {
		return err
	}
	raw, err := rpc(a[0], "chain_getHeader", strings.Trim(string(fh), "\""))
	if err != nil {
		return err
	}
	var hdr struct {
		Number string `json:"number"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return err
	}
	block, err := strconv.ParseUint(strings.TrimPrefix(hdr.Number, "0x"), 16, 64)
	if err != nil {
		return err
	}
	if len(a) == 7 {
		delta, err := strconv.ParseInt(a[6], 10, 64)
		if err != nil {
			return err
		}
		block = uint64(int64(block) + delta)
	}
	mailbox := gateway.NormalMailbox(a[1])
	sig := gateway.SignLeaseGet(key, genesis, mailbox, lease, account, block)
	req, err := http.NewRequest(http.MethodGet, mailbox+"/lease-endpoint-records/"+strconv.FormatUint(lease, 10), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Openinfra-Gateway", hex.EncodeToString(account[:]))
	req.Header.Set("X-Openinfra-Block", strconv.FormatUint(block, 10))
	req.Header.Set("X-Openinfra-Signature", hex.EncodeToString(sig))
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: pki.CurvePreferences()}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("status: none (%v)\n", err)
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	fmt.Printf("status: %d\nbody: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
	return nil
}
