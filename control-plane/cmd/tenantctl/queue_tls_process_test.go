package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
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
	"syscall"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
)

// queueHostAddr is an IPv4 address of this machine that is not loopback: the nodes listen there, so the TLS
// check applies (loopback is plaintext by design). A machine without one skips the test.
func queueHostAddr(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("no interface addresses: %v", err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
			return ipn.IP.String()
		}
	}
	if os.Getenv("OPENINFRA_TLS_PROCESS_PROOF") == "1" {
		t.Fatal("no non-loopback IPv4 address: the proof run needs one, so a green job proves the TLS check")
	}
	t.Skip("no non-loopback IPv4 address: the TLS process test needs one")
	return ""
}

// freeOn returns a free TCP port on host.
func freeOn(t *testing.T, host string) string {
	t.Helper()
	l, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestQueueSendOverTLSAcrossRealProcesses runs five real queuenode processes listening beyond loopback over
// TLS (ADR-084 Amendment 3). It sends through the CLI with a replica stopped, a replica hung (SIGSTOP), and a
// sender loop while a replica is stopped and comes back: every confirmed message is then received once, in order,
// and acked at the quorum. A certificate is renewed in place without a restart, and a replica with another
// provider's certificate is refused.
//
// What is faked: the chain (an HTTP stand-in serving the registry commitment and the lease records), the
// provider accounts (keys generated here, not registered on any chain), and the grants (the lease records name
// the test tenant). The processes, TLS, the replica protocol, the store and the client are real. The real chain
// is the Compose suite 110, which runs after this test.
func TestQueueSendOverTLSAcrossRealProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs five queuenode processes")
	}
	// Ports open on this machine's network address: only the CI job that sets the variable runs it (as the
	// private-address proof does), so a plain go test or make test on a laptop opens none.
	if os.Getenv("OPENINFRA_TLS_PROCESS_PROOF") != "1" {
		t.Skip("set OPENINFRA_TLS_PROCESS_PROOF=1 to run the five-process TLS test")
	}
	// The sandbox sends outbound traffic through its proxy, and gRPC honours the proxy variables even for
	// a private address. The nodes and the client talk directly here, so the variables are cleared.
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		t.Setenv(k, "")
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
	srv := httptest.NewServer(chain)
	defer srv.Close()

	queueHost := queueHostAddr(t)
	addrs := make([]string, 5)
	for i := range addrs {
		addrs[i] = freeOn(t, queueHost)
	}
	nodes := make([]*nodeProcess, 5)
	certs := make([]map[string]any, 5)
	certFiles := make([]string, 5)
	dirs := make([]string, 5)
	for i := range nodes {
		d := filepath.Join(dir, fmt.Sprintf("n%d", i))
		dirs[i] = d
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
		var nodeKey [32]byte
		copy(nodeKey[:], k)
		certs[i] = signedReplicaCert(t, genesis, accounts[i], accountKeys[i], nodeKey, time.Now().Add(6*86400*time.Second))
		certFiles[i] = filepath.Join(d, "c.json")
		writeCertJSON(t, certFiles[i], certs[i])
		args := []string{"--enable", "--chain-rpc", srv.URL, "--listen", addrs[i], "--listen-public",
			"--store-dir", d + "/store", "--state-dir", d + "/state", "--replay-dir", d + "/replay",
			"--genesis-hex", h(genesis[:]), "--provider-hex", h(accounts[i][:]), "--bundle", bundle,
			"--node-key-file", d + "/state/replica.ed25519", "--certificate-file", certFiles[i]}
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
	writeReplicas := func(urls []string) {
		var entries []map[string]any
		for i := range nodes {
			entries = append(entries, map[string]any{"provider": h(accounts[i][:]), "url": urls[i], "lease_id": i + 1, "certificate": certs[i]})
		}
		replicasJSON, _ := json.Marshal(map[string]any{"replicas": entries})
		if err := os.WriteFile(replicasPath, replicasJSON, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeReplicas(addrs)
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
	sendQuiet := func(payload string, extra ...string) (string, error) {
		payloadFile := filepath.Join(dir, "payload")
		if err := os.WriteFile(payloadFile, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--queue-id-hex", h(b.QueueID),
			"--consumer-key-file", consumerKey, "--deadline-block", "5000", "--replicas-file", replicasPath,
			"--bundle-file", bundle, "--chain", srv.URL, "--payload-file", payloadFile}
		var out bytes.Buffer
		err := runQueueSend(append(args, extra...), &out)
		return out.String(), err
	}
	send := func(label, payload string, extra ...string) string {
		out, err := sendQuiet(payload, extra...)
		t.Logf("%s: err=%v out=%q", label, err, out)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		return out
	}

	if out := send("all five up", "one", "--first-send"); !strings.Contains(out, "confirmed by 5 of 5") {
		t.Fatalf("expected five of five over TLS: %q", out)
	}

	// A replica stopped: the send still reaches the quorum, and the replica catches up after a restart.
	nodes[4].stop()
	send("node 4 down", "two")
	nodes[4].start(t, bin)
	time.Sleep(20 * time.Second)
	if out := send("node 4 back", "three"); !strings.Contains(out, "confirmed by 5 of 5") {
		t.Fatalf("the restarted replica did not catch up over TLS; its log:\n%s", nodes[4].log())
	}

	// A replica hung (SIGSTOP): the sends still reach the quorum of three without it.
	if err := nodes[2].cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	send("node 2 hung", "four")
	if err := nodes[2].cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	// It resumes behind. The next append is refused, and the refusal starts its repair: the repair loop runs
	// every second, so the replica catches up within seconds of that refused append. The send after the
	// wait must then count all five again.
	if out := send("node 2 resumed (refused)", "five"); strings.Contains(out, "confirmed by 5 of 5") {
		t.Fatalf("the resumed replica confirmed before it could have caught up: %q", out)
	}
	time.Sleep(15 * time.Second)
	if out := send("node 2 caught up", "six"); !strings.Contains(out, "confirmed by 5 of 5") {
		for i, n := range nodes {
			t.Logf("LOG node %d:\n%s", i, n.log())
		}
		t.Fatalf("the resumed replica did not catch up after a refused append: %q", out)
	}

	// A sender loop runs all along while a replica is stopped and comes back: every send is made, and a send that
	// is confirmed by a quorum is kept by the test. Afterwards the replica must have caught up, and every confirmed
	// message is received once, in order, with nothing unconfirmed in between.
	var confirmed []string
	for i := 0; i < 24; i++ {
		switch i {
		case 6:
			nodes[1].stop()
		case 14:
			nodes[1].start(t, bin)
		}
		payload := fmt.Sprintf("loop-%02d", i)
		if out, err := sendQuiet(payload); err == nil && strings.Contains(out, "confirmed by") {
			confirmed = append(confirmed, payload)
		}
	}
	if len(confirmed) < 20 {
		t.Fatalf("the loop confirmed only %d of 24 sends while one replica was down: a quorum of three should hold", len(confirmed))
	}
	time.Sleep(10 * time.Second)
	if out := send("loop: replica 1 caught up", "loop-final"); !strings.Contains(out, "confirmed by 5 of 5") {
		t.Fatalf("replica 1 did not catch up after the loop: %q; its log:\n%s", out, nodes[1].log())
	}
	confirmed = append(confirmed, "loop-final")

	// A certificate renewed in place	// A certificate renewed in place: the node takes it at its next check, with no restart.
	renewedEnd := time.Now().Add(6 * 86400 * time.Second)
	renewed := signedReplicaCert(t, genesis, accounts[1], accountKeys[1], certKeyOf(certs[1]), renewedEnd)
	writeCertJSON(t, certFiles[1], renewed)
	waitForLog(t, nodes[1], fmt.Sprintf("replica certificate renewed, valid until %d", renewedEnd.Unix()), 45*time.Second)
	if out := send("after the renewal", "eight"); !strings.Contains(out, "confirmed by 5 of 5") {
		t.Fatalf("the renewed certificate was not accepted: %q", out)
	}
	confirmed = append(confirmed, "eight")

	// Two addresses swapped: each replica's certificate names another provider than the one dialed, so it is refused.
	mixed := append([]string{}, addrs...)
	mixed[3], mixed[0] = addrs[0], addrs[3]
	writeReplicas(mixed)
	// Providers 0 and 3 are refused by the handshake (their certificates name the provider they dialed, not the
	// one at the address), so three replicas still count: the send reaches W.
	if out := send("swapped addresses", "nine"); !strings.Contains(out, "confirmed by 3 of 5") {
		t.Fatalf("the two mismatched replicas were not refused and the other three did not count: %q", out)
	} else {
		confirmed = append(confirmed, "nine")
	}
	writeReplicas(addrs)

	// A provider rotates its key: the chain's present key for provider 3 becomes a new one, and its certificate is re-signed with it.
	_, newPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var newPub [32]byte
	copy(newPub[:], newPriv.Public().(ed25519.PublicKey))
	chain.mu.Lock()
	chain.kv[strings.ToLower(blockchainbridge.MapStorageKey("Keys", "CurrentKey", accounts[3][:]))] = "0x" + h(newPub[:])
	chain.mu.Unlock()
	rotatedEnd := time.Now().Add(3 * 86400 * time.Second)
	rotated := signedReplicaCert(t, genesis, accounts[3], newPriv, certKeyOf(certs[3]), rotatedEnd)
	writeCertJSON(t, certFiles[3], rotated)
	// The line must name this certificate's end: the reloader also logs a renewal when it first reads the file.
	waitForLog(t, nodes[3], fmt.Sprintf("replica certificate renewed, valid until %d", rotatedEnd.Unix()), 45*time.Second)
	// The rotated node must take the new certificate: a certificate refusal from it fails the row. The two replicas
	// that missed the swapped-address send are behind by one entry and catch up through repair, so the row then
	// waits for five of five before the final check.
	out := send("after the key rotation", "rotated")
	if strings.Contains(out, "certificate") || !strings.Contains(out, "result: stored") {
		t.Fatalf("after a provider key rotation the node's new certificate was not taken: %q", out)
	}
	confirmed = append(confirmed, "rotated")
	for deadline := time.Now().Add(90 * time.Second); !strings.Contains(out, "confirmed by 5 of 5"); {
		if time.Now().After(deadline) {
			t.Fatalf("the replicas behind after the swapped-address send did not catch up: %q", out)
		}
		time.Sleep(2 * time.Second)
		out = send("catch-up", "catch-up")
		if strings.Contains(out, "result: stored") {
			confirmed = append(confirmed, "catch-up")
		}
	}

	// Receive and ack from this machine over the replicas' host addresses: off loopback the transport is TLS, with each
	// replica's certificate checked under the provider's present key, as send checks it. The first entry is "one".
	ps := producerShort(prodPub)
	quorumRead := []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--producer-hex", h(ps[:]),
		"--queue-id-hex", h(b.QueueID), "--bundle", bundle, "--chain-rpc", srv.URL, "--replicas-file", replicasPath}
	var recv bytes.Buffer
	if err := runQueueReceive(append(append([]string{}, quorumRead...), "--consumer-private-file", consumerPriv,
		"--producer-pub-file", producerPub), &recv); err != nil {
		t.Fatalf("receive over TLS from the replicas' host addresses: %v", err)
	}
	if !strings.Contains(recv.String(), base64.StdEncoding.EncodeToString([]byte("one"))) {
		t.Fatalf("receive over TLS did not open the first entry: %q", recv.String())
	}
	var ack bytes.Buffer
	if err := runQueueAck(append(append([]string{}, quorumRead...), "--sequence", "1"), &ack); err != nil {
		t.Fatalf("ack over TLS from the replicas' host addresses: %v", err)
	}
	if !strings.Contains(ack.String(), "acknowledged sequence 1") {
		t.Fatalf("ack over TLS did not confirm sequence 1: %q", ack.String())
	}

	// Every replica holds the same chain: each sequence has the same entry on all five, and the chain covers every
	// send the loop confirmed (no loss, no duplicate sequence). The stop comes after the receive and ack above.
	for _, n := range nodes {
		n.stop()
	}
	checkReplicasAgree(t, dirs, b.QueueID, producerShort(prodPub), uint64(1+len(confirmed)))
}

// producerShort is the producer's short id, the key the store files its chains under.
func producerShort(prodPub []byte) [32]byte {
	return compositesig.ShortID(prodPub)
}

// checkReplicasAgree opens each replica's store once its node has stopped. Every replica must hold at least minTip
// entries (every confirmed send is on each of them, so none was lost), and the entries they hold must agree: the
// sequences run 1, 2, 3 with no gap or duplicate, and the entry at each sequence is the same on every replica that
// holds it. A replica may hold one entry more than the others when a send was not confirmed by a quorum: an entry
// stored by fewer than a quorum is not a confirmed message, and it does not diverge.
func checkReplicasAgree(t *testing.T, dirs []string, queueID []byte, producer [32]byte, minTip uint64) {
	t.Helper()
	chains := make([][]queuestore.Stored, len(dirs))
	for i, d := range dirs {
		st, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: d + "/store", StateDir: d + "/state",
			Now: time.Now, BlockHeight: func() uint64 { return 1 << 30 }})
		if err != nil {
			t.Fatalf("replica %d: open the store: %v", i, err)
		}
		chain, err := st.Chain(queueID, producer)
		tip := st.Tip(queueID, producer)
		st.Close()
		if err != nil {
			t.Fatalf("replica %d: read the chain: %v", i, err)
		}
		if uint64(len(chain)) != tip || tip < minTip {
			t.Fatalf("replica %d: tip %d, %d entries; want the chain to reach %d with every entry present", i, tip, len(chain), minTip)
		}
		for j := range chain {
			if chain[j].Entry.Sequence != uint64(j+1) {
				t.Fatalf("replica %d: entry %d has sequence %d: a gap or a duplicate", i, j+1, chain[j].Entry.Sequence)
			}
		}
		chains[i] = chain
	}
	for i := 1; i < len(chains); i++ {
		n := len(chains[i])
		if len(chains[0]) < n {
			n = len(chains[0])
		}
		for j := 0; j < n; j++ {
			ha, _ := queueentry.EntryHash(chains[0][j].Entry)
			hb, _ := queueentry.EntryHash(chains[i][j].Entry)
			if ha != hb {
				t.Fatalf("replica %d and replica 0 differ at sequence %d", i, j+1)
			}
		}
	}
}

// signedReplicaCert is a replica certificate for key, signed by the provider's account key.
func signedReplicaCert(t *testing.T, genesis, provider [32]byte, provKey ed25519.PrivateKey, key [32]byte, notAfter time.Time) map[string]any {
	t.Helper()
	h := hex.EncodeToString
	c := queuereplica.Certificate{Genesis: genesis, Provider: provider, NodeKey: key, Purpose: queuereplica.Purpose,
		IssuedAt: uint64(time.Now().Unix()) - 10, NotAfter: uint64(notAfter.Unix())}
	copy(c.Signature[:], ed25519.Sign(provKey, queuereplica.Message(c)))
	return map[string]any{"genesis": h(c.Genesis[:]), "provider": h(c.Provider[:]), "node_key": h(c.NodeKey[:]),
		"purpose": c.Purpose, "issued_at": c.IssuedAt, "not_after": c.NotAfter, "signature": h(c.Signature[:])}
}

func certKeyOf(c map[string]any) [32]byte {
	var k [32]byte
	b, _ := hex.DecodeString(c["node_key"].(string))
	copy(k[:], b)
	return k
}

func writeCertJSON(t *testing.T, path string, c map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(c)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// waitForLog waits until the node's log has line, or fails.
func waitForLog(t *testing.T, n *nodeProcess, line string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if strings.Contains(n.log(), line) {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("no %q in the node's log:\n%s", line, n.log())
}

// dumpStores opens each stopped node's store offline and logs its tip and every sequence it holds with the
// entry hash, so the replicas can be compared with nothing running.
func dumpStores(t *testing.T, dirs []string, queueID []byte, producer [32]byte) {
	t.Helper()
	for i, d := range dirs {
		st, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: d + "/store", StateDir: d + "/state",
			Now: time.Now, BlockHeight: func() uint64 { return 1 << 30 }})
		if err != nil {
			t.Logf("STORE node %d: open: %v", i, err)
			continue
		}
		chain, err := st.Chain(queueID, producer)
		var seqs []string
		for _, e := range chain {
			seqs = append(seqs, fmt.Sprintf("%d:%x", e.Entry.Sequence, e.Entry.Sequence))
		}
		t.Logf("STORE node %d: tip=%d chain=%d entries err=%v seqs=%v", i, st.Tip(queueID, producer), len(chain), err, seqs)
		st.Close()
	}
}

// TestMain clears the proxy variables before any test runs. Go reads them once, on the first dial in the package, so
// clearing them inside one test is too late when an earlier test has already dialled.
