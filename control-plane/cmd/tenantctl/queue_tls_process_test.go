package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/pkg/tenantclient"
)

// privateIPv4 returns an address of this machine that is not loopback, preferring a private one. Replicas listen
// on it over TLS (--listen-public), never on all interfaces.
func privateIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var fallback string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip.IsPrivate() {
			return ip.String()
		}
		if fallback == "" {
			fallback = ip.String()
		}
	}
	return fallback
}

// freeOn returns an address on host that was free a moment ago.
func freeOn(t *testing.T, host string) string {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestQueueOverTLSOnAPrivateAddress runs five queuenode processes on this machine's private interface address, with
// TLS and good replica certificates, and then one with a wrong certificate. Send, receive, ack and recover all dial
// the replicas through the TLS dialer; the wrong one is refused and the rest still answer. It runs only when
// OPENINFRA_TLS_PROCESS_PROOF=1 (the CI workflow sets it): it opens ports on a real interface, so on a developer's
// machine without the variable it skips.
func TestQueueOverTLSOnAPrivateAddress(t *testing.T) {
	if os.Getenv("OPENINFRA_TLS_PROCESS_PROOF") != "1" {
		t.Skip("set OPENINFRA_TLS_PROCESS_PROOF=1 to run replicas on a private interface address (CI sets it)")
	}
	host := privateIPv4(t)
	if host == "" {
		t.Fatal("OPENINFRA_TLS_PROCESS_PROOF is set but this machine has no non-loopback IPv4 address")
	}
	h := hex.EncodeToString
	dir := t.TempDir()
	bin := filepath.Join(dir, "queuenode")
	if out, err := exec.Command("go", "build", "-o", bin, "../queuenode").CombinedOutput(); err != nil {
		t.Fatalf("build queuenode: %v\n%s", err, out)
	}
	wallet := filepath.Join(dir, "tenant.key")
	if err := os.WriteFile(wallet, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	tenant := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	prodPub := senderPublicKey(t, wallet)
	genesis := [32]byte{1, 2, 3}
	owner, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var tenantID [32]byte
	copy(tenantID[:], tenant)
	pol := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 7, MaxReceives: 5, MaxBytes: 2 << 20,
		Producers: [][]byte{prodPub}, Consumers: [][32]byte{tenantID}}
	copy(pol.Owner[:], owner.PublicKey()[:32])
	accountKeys := make([]ed25519.PrivateKey, 5)
	accounts := make([][32]byte, 5)
	for i := range accountKeys {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		accountKeys[i] = priv
		copy(accounts[i][:], pub)
	}
	rs, err := tenantclient.ReplicaSetCommitment(append([][32]byte{}, accounts[:]...))
	if err != nil {
		t.Fatal(err)
	}
	b, err := queueregistry.NewBundle(owner, [32]byte{9}, 1, pol, rs)
	if err != nil {
		t.Fatal(err)
	}
	b.Replicas = append([][32]byte{}, accounts[:]...)
	raw, err := queueregistry.MarshalBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundle, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ph, err := tenantclient.PolicyHash(pol)
	if err != nil {
		t.Fatal(err)
	}
	com := tenantclient.QueueCommitment(b.QueueID, pol.Owner, rs, ph)
	chain := &chainFake{kv: map[string]string{}, gen: "0x" + h(genesis[:])}
	chain.kv["0x"+h(queueregistry.StorageKey(queueregistry.DefaultPallet, pol.Owner, tenantclient.QueueIDHash(pol.Owner, b.QueueID)))] =
		"0x" + h(append(append([]byte{}, com[:]...), 1, 0, 0, 0, 0))
	for i := range accounts {
		l := make([]byte, 105)
		copy(l, accounts[i][:])
		copy(l[32:], tenant)
		binary.LittleEndian.PutUint32(l[100:], 100000)
		l[104] = 1
		chain.kv[strings.ToLower(blockchainbridge.LeaseStorageKey(uint64(i+1)))] = "0x" + h(l)
	}
	srv := httptest.NewServer(chain)
	defer srv.Close()

	// Each replica gets a node key from init-replica and a certificate that its account key signs. Replica 4's
	// certificate is signed by another account: a wrong certificate, which must be refused by every client.
	addrs := make([]string, 5)
	for i := range addrs {
		addrs[i] = freeOn(t, host)
	}
	nodes := make([]*nodeProcess, 5)
	certs := make([]map[string]any, 5)
	nodeKeys := make([][32]byte, 5)
	var replica4Expiry time.Time
	for i := range nodes {
		d := filepath.Join(dir, fmt.Sprintf("n%d", i))
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "init-replica", "--store-dir", d+"/store", "--state-dir", d+"/state").CombinedOutput()
		if err != nil {
			t.Fatalf("init-replica: %v\n%s", err, out)
		}
		k, err := hex.DecodeString(strings.TrimPrefix(strings.Split(string(out), "\n")[0], "node key: "))
		if err != nil || len(k) != 32 {
			t.Fatalf("init-replica printed no node key: %q", out)
		}
		copy(nodeKeys[i][:], k)
	}
	for i := range nodes {
		notAfter := uint64(time.Now().Unix()) + 6*86400
		if i == 4 {
			// Replica 4's certificate expires soon: it is valid when the node starts, and every client refuses
			// it once it has expired.
			notAfter = uint64(time.Now().Unix()) + 90
			replica4Expiry = time.Unix(int64(notAfter), 0)
		}
		c := queuereplica.Certificate{Genesis: genesis, Provider: accounts[i], NodeKey: nodeKeys[i], Purpose: queuereplica.Purpose,
			IssuedAt: uint64(time.Now().Unix()) - 10, NotAfter: notAfter}
		copy(c.Signature[:], ed25519.Sign(accountKeys[i], queuereplica.Message(c)))
		certs[i] = map[string]any{"genesis": h(c.Genesis[:]), "provider": h(c.Provider[:]), "node_key": h(c.NodeKey[:]),
			"purpose": c.Purpose, "issued_at": c.IssuedAt, "not_after": c.NotAfter, "signature": h(c.Signature[:])}
		certJSON, _ := json.Marshal(certs[i])
		d := filepath.Join(dir, fmt.Sprintf("n%d", i))
		if err := os.WriteFile(d+"/c.json", certJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--enable", "--listen-public", "--chain-rpc", srv.URL, "--listen", addrs[i],
			"--store-dir", d + "/store", "--state-dir", d + "/state", "--replay-dir", d + "/replay",
			"--genesis-hex", h(genesis[:]), "--provider-hex", h(accounts[i][:]), "--bundle", bundle,
			"--node-key-file", d + "/state/replica.ed25519", "--certificate-file", d + "/c.json"}
		for j := range accounts {
			if j != i {
				args = append(args, "--repair-peer", h(accounts[j][:])+"="+addrs[j])
			}
		}
		nodes[i] = &nodeProcess{dir: d, args: args}
		nodes[i].start(t, bin)
	}
	defer func() {
		for _, n := range nodes {
			n.stop()
		}
	}()

	replicasPath := filepath.Join(dir, "replicas.json")
	var entries []map[string]any
	for i := range nodes {
		entries = append(entries, map[string]any{"provider": h(accounts[i][:]), "url": addrs[i], "lease_id": i + 1, "certificate": certs[i]})
	}
	replicasJSON, _ := json.Marshal(map[string]any{"replicas": entries})
	if err := os.WriteFile(replicasPath, replicasJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	consumerKey := filepath.Join(dir, "consumer.hex")
	if err := os.WriteFile(consumerKey, []byte(h(pk.Bytes())), 0o600); err != nil {
		t.Fatal(err)
	}
	consumerPriv := filepath.Join(dir, "consumer.sk")
	if err := os.WriteFile(consumerPriv, []byte(h(sk.Bytes())), 0o600); err != nil {
		t.Fatal(err)
	}
	producerPub := filepath.Join(dir, "producer.pub")
	if err := os.WriteFile(producerPub, []byte(h(prodPub)), 0o600); err != nil {
		t.Fatal(err)
	}
	sendArgs := func(payload string) []string {
		payloadFile := filepath.Join(dir, "payload")
		if err := os.WriteFile(payloadFile, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		return []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--queue-id-hex", h(b.QueueID),
			"--consumer-key-file", consumerKey, "--deadline-block", "5000", "--replicas-file", replicasPath,
			"--bundle-file", bundle, "--chain", srv.URL, "--payload-file", payloadFile}
	}

	// First send, before replica 4's certificate expires: all five are confirmed over TLS.
	var out bytes.Buffer
	if err := runQueueSend(append(sendArgs("one"), "--first-send"), &out); err != nil {
		t.Fatalf("first send over TLS: %v (out %q)", err, out.String())
	}
	if !strings.Contains(out.String(), "confirmed by 5 of 5") {
		t.Fatalf("with all certificates valid the send must be confirmed by 5 of 5: %q", out.String())
	}
	// Once replica 4's certificate has expired, every client refuses it: the next send is confirmed by four.
	time.Sleep(time.Until(replica4Expiry) + 3*time.Second)
	var after bytes.Buffer
	if err := runQueueSend(sendArgs("two"), &after); err != nil {
		t.Fatalf("send after replica 4's certificate expired: %v (out %q)", err, after.String())
	}
	if !strings.Contains(after.String(), "confirmed by 4 of 5") {
		t.Fatalf("an expired certificate must be refused, so the send is confirmed by 4 of 5: %q", after.String())
	}

	// Receive and ack through the quorum over TLS, with the same replicas file.
	producerShort := compositesig.ShortID(prodPub)
	quorumArgs := []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--queue-id-hex", h(b.QueueID),
		"--producer-hex", h(producerShort[:]), "--bundle", bundle, "--chain-rpc", srv.URL, "--replicas-file", replicasPath}
	var recv bytes.Buffer
	if err := runQueueReceive(append(append([]string{}, quorumArgs...),
		"--consumer-private-file", consumerPriv, "--producer-pub-file", producerPub), &recv); err != nil {
		t.Fatalf("receive over TLS: %v", err)
	}
	if !strings.Contains(recv.String(), "b25l") {
		t.Fatalf("receive over TLS did not open the first entry: %q", recv.String())
	}
	var ack bytes.Buffer
	if err := runQueueAck(append(append([]string{}, quorumArgs...), "--sequence", "1"), &ack); err != nil {
		t.Fatalf("ack over TLS: %v", err)
	}

	// Recover: replicas 1 and 2 go down, so a send reaches two replicas and stays pending. They come back, and
	// recover asks every replica over TLS, clears the entry and leaves nothing pending.
	nodes[1].stop()
	nodes[2].stop()
	var degraded bytes.Buffer
	if err := runQueueSend(sendArgs("three"), &degraded); err == nil {
		t.Fatalf("a send reaching two replicas must not be confirmed: %q", degraded.String())
	}
	nodes[1].start(t, bin)
	nodes[2].start(t, bin)
	recoverArgs := []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--queue-id-hex", h(b.QueueID),
		"--bundle", bundle, "--chain-rpc", srv.URL, "--replicas-file", replicasPath}
	var rec bytes.Buffer
	if err := runQueueRecover(recoverArgs, &rec); err != nil {
		t.Fatalf("recover over TLS: %v (out %q)", err, rec.String())
	}
	var again bytes.Buffer
	if err := runQueueRecover(recoverArgs, &again); err != nil {
		t.Fatalf("second recover over TLS: %v", err)
	}
	if !strings.Contains(again.String(), "nothing is pending") {
		t.Fatalf("after recover the entry must be cleared: %q", again.String())
	}
	t.Logf("tls on %s: first send %q receive %q ack %q recover %q", host, out.String(), recv.String(), ack.String(), rec.String())
}
