package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/openinfra/network/internal/ownname"
)

// ownGatewayStatus is the gateway's answer for one lease (POST /v2/status).
type ownGatewayStatus struct {
	Name   string `json:"name"`
	Lease  uint64 `json:"lease"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// runOwnGatewayStatus asks the gateway what it does with one lease of one name. The request is
// signed with the wallet's present key, so only the account that holds the lease gets an answer.
func runOwnGatewayStatus(f *ownFlags, out io.Writer) error {
	if *f.wallet == "" || *f.name == "" || *f.lease == 0 || *f.genesis == "" || *f.gateway == "" || *f.chain == "" {
		return errors.New("status with --intake needs --wallet, --name, --lease, --genesis, --gateway and --chain")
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
	// The wallet must hold the present key, or the gateway would answer 403 anyway.
	if _, _, err := ownAttach(ctx, f, ck, *f.lease); err != nil {
		return err
	}
	issued := time.Now().Unix()
	msg, err := ownname.StatusMessage(*f.name, *f.lease, genesis, gateway, issued)
	if err != nil {
		return err
	}
	sig, err := ck.Sign(ownname.StatusContext, msg)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"name": *f.name, "lease": *f.lease,
		"genesis": *f.genesis, "gateway": *f.gateway,
		"issued_at": issued,
		"key":       hex.EncodeToString(ck.PublicKey()),
		"signature": hex.EncodeToString(sig),
	})
	if err != nil {
		return err
	}
	status, reply, err := postOwnStatus(*f.intake, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("the gateway answered %d for the status of lease %d: %s", status, *f.lease, reply)
	}
	var ans ownGatewayStatus
	if err := json.Unmarshal([]byte(reply), &ans); err != nil {
		return fmt.Errorf("the gateway's status answer is unreadable: %w", err)
	}
	fmt.Fprintf(out, "%s, lease %d: %s\n%s\n", ans.Name, ans.Lease, ans.State, ans.Reason)
	return nil
}

// postOwnStatus sends one signed status request to the gateway's intake.
func postOwnStatus(base string, body []byte) (int, string, error) {
	if err := checkHTTPSOrLoopback(strings.TrimRight(base, "/")); err != nil {
		return 0, "", errors.New("the intake must be https, or loopback http for tests")
	}
	url := strings.TrimRight(base, "/") + "/v2/status"
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, strings.TrimSpace(string(reply)), nil
}
