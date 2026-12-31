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

// freeOnPrivate returns five addresses on host that were free a moment ago.
func freeOnPrivate(t *testing.T, host string) []string {
	t.Helper()
	out := make([]string, 5)
	for i := range out {
		l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		out[i] = l.Addr().String()
		l.Close()
	}
	return out
}

// TestQueueOverTLSOnAPrivateAddress runs replicas on this machine's private interface address with TLS, and checks
// what each client does with the replicas that are not good. Replicas 0, 1 and 2 have good certificates. Replica 3's
// certificate expires soon after it starts. Replica 4's address is served by a process whose valid certificate is
// for provider 0, so a client dialing provider 4 must refuse it. Send, receive, ack and recover all dial through the
// TLS dialer, and each refusal is checked by its reason. The test runs only when OPENINFRA_TLS_PROCESS_PROOF=1 (CI
// sets it); on a developer's machine without it, it skips. With it set and no private address, it fails.
func TestQueueOverTLSOnAPrivateAddress(t *testing.T) {
	if os.Getenv("OPENINFRA_TLS_PROCESS_PROOF") != "1" {
		t.Skip("set OPENINFRA_TLS_PROCESS_PROOF=1 to run replicas on a private interface address (CI sets it)")
	}
	t.Run("first key", func(t *testing.T) { tlsQueueProof(t, false) })
	// A customer that rotated its key: the lease and the policy name the account, the wallet holds the new key, and
	// every step signs with the key in force. Kept in CI so that a lost line cannot lock out only rotated customers.
	t.Run("rotated key", func(t *testing.T) { tlsQueueProof(t, true) })
}

// tlsQueueProof runs the queue over TLS on a private address. With rotated set, the wallet key is the customer's
// new key and the chain names the old account for it.
func tlsQueueProof(t *testing.T, rotated bool) {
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
	// account is the chain account the lease and the policy name: the wallet key, or the first key when rotated.
	account := tenant
	if rotated {
		account = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)).Public().(ed25519.PublicKey)
	}
	prodPub := senderPublicKey(t, wallet)
	genesis := [32]byte{1, 2, 3}
	owner, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var tenantID [32]byte
	copy(tenantID[:], account)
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
	b, err := queueregistry.NewBundle(owner, [32]byte(owner.PublicKey()[:32]), [32]byte{9}, 1, pol, rs)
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
		copy(l[32:], pol.Owner[:]) // the lease belongs to the queue owner
		binary.LittleEndian.PutUint32(l[100:], 100000)
		l[104] = 1
		chain.kv[strings.ToLower(blockchainbridge.LeaseStorageKey(uint64(i+1)))] = "0x" + h(l)
	}
	if rotated {
		// Keys: the account's key in force is the wallet key, and the wallet key acts for the account.
		chain.kv[blockchainbridge.MapStorageKey("Keys", "CurrentKey", account)] = "0x" + h(tenant)
		chain.kv[blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", tenant)] = "0x" + h(account)
	}
	srv := httptest.NewServer(chain)
	defer srv.Close()

	// Node keys: one per replica from init-replica, and one for the process that serves replica 4's address.
	initKey := func(d string) [32]byte {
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
		var key [32]byte
		copy(key[:], k)
		return key
	}
	// certMap returns the JSON form of a certificate of provider, signed by signer, for nodeKey.
	certMap := func(provider [32]byte, signer ed25519.PrivateKey, nodeKey [32]byte, notAfter uint64) map[string]any {
		c := queuereplica.Certificate{Genesis: genesis, Provider: provider, NodeKey: nodeKey, Purpose: queuereplica.Purpose,
			IssuedAt: uint64(time.Now().Unix()) - 10, NotAfter: notAfter}
		copy(c.Signature[:], ed25519.Sign(signer, queuereplica.Message(c)))
		return map[string]any{"genesis": h(c.Genesis[:]), "provider": h(c.Provider[:]), "node_key": h(c.NodeKey[:]),
			"purpose": c.Purpose, "issued_at": c.IssuedAt, "not_after": c.NotAfter, "signature": h(c.Signature[:])}
	}
	// certFor writes the certificate a node reads at its start, to path.
	certFor := func(path string, provider [32]byte, signer ed25519.PrivateKey, nodeKey [32]byte, notAfter uint64) {
		j, _ := json.Marshal(certMap(provider, signer, nodeKey, notAfter))
		if err := os.WriteFile(path, j, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	nodeDirs := make([]string, 5)
	nodeKeys := make([][32]byte, 5)
	// certs are the replicas file's certificates, valid for six days. The node's own certificate is the one a
	// client checks in the TLS handshake; replica 3's expires soon after the node starts.
	certs := make([]map[string]any, 5)
	var replica3Expiry time.Time
	for i := range nodeDirs {
		nodeDirs[i] = filepath.Join(dir, fmt.Sprintf("n%d", i))
		nodeKeys[i] = initKey(nodeDirs[i])
		fileNotAfter := uint64(time.Now().Unix()) + 6*86400
		certs[i] = certMap(accounts[i], accountKeys[i], nodeKeys[i], fileNotAfter)
		nodeNotAfter := fileNotAfter
		if i == 3 {
			nodeNotAfter = uint64(time.Now().Unix()) + 90
			replica3Expiry = time.Unix(int64(nodeNotAfter), 0)
		}
		certFor(nodeDirs[i]+"/c.json", accounts[i], accountKeys[i], nodeKeys[i], nodeNotAfter)
	}
	// The process at replica 4's address: its own node key, and a valid certificate for provider 0.
	impDir := filepath.Join(dir, "imposter")
	impKey := initKey(impDir)
	certFor(impDir+"/c.json", accounts[0], accountKeys[0], impKey, uint64(time.Now().Unix())+6*86400)

	// Nodes on the private address, with cleanup registered before the first start, so a failure midway stops
	// every process that is already running.
	nodes := make([]*nodeProcess, 5)
	imposter := &nodeProcess{dir: impDir}
	defer func() {
		for _, n := range nodes {
			if n != nil {
				n.stop()
			}
		}
		imposter.stop()
	}()
	for i := range nodes {
		nodes[i] = &nodeProcess{dir: nodeDirs[i]}
	}

	// A port can be taken by another process between its pick and the node's bind. A bind failure picks new
	// ports and starts the set again, up to five times; the assertions do not change.
	var addrs []string
	argsFor := func(i int) []string {
		d := nodes[i].dir
		args := []string{"--enable", "--listen-public", "--chain-rpc", srv.URL, "--listen", addrs[i],
			"--store-dir", d + "/store", "--state-dir", d + "/state", "--replay-dir", d + "/replay",
			"--genesis-hex", h(genesis[:]), "--provider-hex", h(accounts[i][:]), "--bundle", bundle,
			"--node-key-file", d + "/state/replica.ed25519", "--certificate-file", d + "/c.json"}
		for j := range accounts {
			if j != i {
				args = append(args, "--repair-peer", h(accounts[j][:])+"="+addrs[j])
			}
		}
		return args
	}
	impArgs := func() []string {
		return []string{"--enable", "--listen-public", "--chain-rpc", srv.URL, "--listen", addrs[4],
			"--store-dir", impDir + "/store", "--state-dir", impDir + "/state", "--replay-dir", impDir + "/replay",
			"--genesis-hex", h(genesis[:]), "--provider-hex", h(accounts[0][:]), "--bundle", bundle,
			"--node-key-file", impDir + "/state/replica.ed25519", "--certificate-file", impDir + "/c.json"}
	}
	for attempt := 1; ; attempt++ {
		addrs = freeOnPrivate(t, host)
		bound := true
		// Replicas 0 to 3 run here. Replica 4's address is the imposter's, so no node 4 is started.
		for i := range nodes[:4] {
			nodes[i].args = argsFor(i)
			if err := nodes[i].tryStart(bin); err != nil {
				if err != errAddrInUse {
					t.Fatal(err)
				}
				bound = false
				break
			}
		}
		if bound {
			imposter.args = impArgs()
			if err := imposter.tryStart(bin); err != nil {
				if err != errAddrInUse {
					t.Fatal(err)
				}
				bound = false
			}
		}
		if bound {
			break
		}
		for _, n := range nodes {
			n.stop()
		}
		imposter.stop()
		if attempt == 5 {
			t.Fatal("the replicas could not bind after five sets of ports")
		}
	}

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

	// First send, before replica 3's certificate expires: replicas 0 to 3 confirm, and replica 4 is refused because
	// its valid certificate is for provider 0, not the one dialed.
	var out bytes.Buffer
	if err := runQueueSend(append(sendArgs("one"), "--first-send"), &out); err != nil {
		t.Fatalf("first send over TLS: %v (out %q)", err, out.String())
	}
	if !strings.Contains(out.String(), "confirmed by 4 of 5") {
		t.Fatalf("replicas 0 to 3 must confirm and replica 4 must be refused: %q", out.String())
	}
	if !strings.Contains(out.String(), "not the one dialed") {
		t.Fatalf("replica 4 must be refused because its certificate is for another provider: %q", out.String())
	}

	// After replica 3's certificate has expired, the next send is confirmed by replicas 0, 1 and 2 only.
	time.Sleep(time.Until(replica3Expiry) + 3*time.Second)
	var after bytes.Buffer
	if err := runQueueSend(sendArgs("two"), &after); err != nil {
		t.Fatalf("send after replica 3's certificate expired: %v (out %q)", err, after.String())
	}
	if !strings.Contains(after.String(), "confirmed by 3 of 5") {
		t.Fatalf("with replica 3 expired the send must be confirmed by 3 of 5: %q", after.String())
	}
	if !strings.Contains(after.String(), "outside its validity window") {
		t.Fatalf("replica 3 must be refused for its expired certificate:\n%s", after.String())
	}

	// Receive and ack through the quorum over TLS, with the same replicas file.
	producerShort := compositesig.ShortID(prodPub)
	quorumArgs := []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--queue-id-hex", h(b.QueueID),
		"--producer-hex", h(producerShort[:]), "--bundle", bundle, "--chain-rpc", srv.URL, "--replicas-file", replicasPath}
	var recv bytes.Buffer
	receiveArgs := append(append([]string{}, quorumArgs...),
		"--consumer-private-file", consumerPriv, "--producer-pub-file", producerPub)
	if rotated {
		// The chain says this key was rotated in, and it has no read record and no marker: refused until the
		// customer says that the account has never read this queue (QG245).
		if err := runQueueReceive(receiveArgs, &recv); err == nil || !strings.Contains(err.Error(), "--first-read") || recv.Len() != 0 {
			t.Fatalf("a rotated key with no record must be refused, got %v %q", err, recv.String())
		}
		receiveArgs = append(receiveArgs, "--first-read")
	}
	if err := runQueueReceive(receiveArgs, &recv); err != nil {
		t.Fatalf("receive over TLS: %v", err)
	}
	if !strings.Contains(recv.String(), "b25l") {
		t.Fatalf("receive over TLS did not open the first entry: %q", recv.String())
	}
	var ack bytes.Buffer
	if err := runQueueAck(append(append([]string{}, quorumArgs...), "--sequence", "1"), &ack); err != nil {
		t.Fatalf("ack over TLS: %v", err)
	}

	// Recover: replicas 1 and 2 go down, so a send reaches only replica 0 and stays pending. They come back, and
	// recover asks each replica over TLS, clears the entry and leaves nothing pending.
	nodes[1].stop()
	nodes[2].stop()
	var degraded bytes.Buffer
	if err := runQueueSend(sendArgs("three"), &degraded); err == nil {
		t.Fatalf("a send reaching one replica must not be confirmed: %q", degraded.String())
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
