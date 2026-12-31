package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/pkg/tenantclient"
)

// chainFake answers the finalized-chain reads the real queuenode and tenantctl make: the head, the
// genesis hash, a header, a timestamp, and storage values set by the test. A provider's present key is
// its account unless the test sets one.
type chainFake struct {
	mu  sync.Mutex
	kv  map[string]string
	gen string
}

func (f *chainFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID     any
		Method string
		Params []any
	}
	_ = json.NewDecoder(r.Body).Decode(&q)
	f.mu.Lock()
	defer f.mu.Unlock()
	head := "0x" + strings.Repeat("ab", 32)
	var res any
	switch q.Method {
	case "chain_getFinalizedHead":
		res = head
	case "chain_getBlockHash":
		res = f.gen
	case "chain_getHeader":
		res = map[string]any{"number": "0x10", "parentHash": head, "stateRoot": head, "extrinsicsRoot": head, "digest": map[string]any{"logs": []string{}}}
	case "state_getStorage":
		k := strings.ToLower(q.Params[0].(string))
		if k == strings.ToLower(blockchainbridge.TimestampNowStorageKey()) {
			b := make([]byte, 8)
			binary.LittleEndian.PutUint64(b, uint64(time.Now().UnixMilli()))
			res = "0x" + hex.EncodeToString(b)
		} else if v, ok := f.kv[k]; ok {
			res = v
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": res})
}

// lockedBuffer is a log that the node's output is copied into from two goroutines: the exec copy of
// stderr and the scanner of stdout. Both write through its lock.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// nodeProcess is one real queuenode process, started from the built binary.
type nodeProcess struct {
	dir    string
	args   []string
	cmd    *exec.Cmd
	stdout *lockedBuffer
}

// errAddrInUse is a node that exited because its listen address was taken.
var errAddrInUse = fmt.Errorf("listen address in use")

// start runs the binary and returns once it reports that it serves.
func (n *nodeProcess) start(t *testing.T, bin string) {
	t.Helper()
	if err := n.tryStart(bin); err != nil {
		t.Fatal(err)
	}
}

// tryStart is start without the test failure: a node that exits before it serves returns errAddrInUse when its
// listen address was taken, and any other error otherwise.
func (n *nodeProcess) tryStart(bin string) error {
	n.cmd = exec.Command(bin, n.args...)
	n.cmd.Dir = n.dir
	pipe, err := n.cmd.StdoutPipe()
	if err != nil {
		return err
	}
	n.stdout = &lockedBuffer{}
	n.cmd.Stderr = n.stdout
	if err := n.cmd.Start(); err != nil {
		return err
	}
	served := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		sc := bufio.NewScanner(pipe)
		once := false
		for sc.Scan() {
			_, _ = n.stdout.Write([]byte(sc.Text() + "\n"))
			if !once && strings.Contains(sc.Text(), "serving on ") {
				once = true
				close(served)
			}
		}
	}()
	select {
	case <-served:
		return nil
	case <-exited:
	case <-time.After(20 * time.Second):
		n.stop()
		return fmt.Errorf("node did not start: %s", n.log())
	}
	n.stop()
	if strings.Contains(n.log(), "address already in use") {
		return errAddrInUse
	}
	return fmt.Errorf("node exited before it served: %s", n.log())
}

func (n *nodeProcess) stop() {
	if n.cmd != nil && n.cmd.Process != nil {
		_ = n.cmd.Process.Kill()
		_ = n.cmd.Wait()
	}
}

func (n *nodeProcess) log() string {
	return n.stdout.String()
}

// freeLoopbacks returns five loopback addresses that were free a moment ago.
func freeLoopbacks(t *testing.T) []string {
	t.Helper()
	out := make([]string, 5)
	for i := range out {
		out[i] = freeLoopback(t)
	}
	return out
}

// freeLoopback returns a loopback address that was free a moment ago.
func freeLoopback(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestQueueRepairAcrossRealProcesses runs five real queuenode processes, built from this tree, with
// real keys: the present key of each provider is its account, and each node key is certified by that
// account. A node is stopped during two sends. It comes back with no new traffic at all, must repair
// itself, and must then confirm a send with all five (ADR-084 amendment 2 and 3, QG99 and QG102).
func TestQueueRepairAcrossRealProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs five queuenode processes")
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
	b.Replicas = append([][32]byte{}, accounts[:]...) // the owner's bundle lists its replicas (not signed)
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
		copy(l[32:], pol.Owner[:]) // the lease belongs to the queue owner (option 3)
		binary.LittleEndian.PutUint32(l[100:], 100000)
		l[104] = 1
		chain.kv[strings.ToLower(blockchainbridge.LeaseStorageKey(uint64(i+1)))] = "0x" + h(l)
	}
	srv := httptest.NewServer(chain)
	defer srv.Close()

	// Each replica gets a node key from init-replica and a certificate that its account key signs.
	addrs := freeLoopbacks(t)
	nodes := make([]*nodeProcess, 5)
	certs := make([]map[string]any, 5)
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
		var nodeKey [32]byte
		copy(nodeKey[:], k)
		c := queuereplica.Certificate{Genesis: genesis, Provider: accounts[i], NodeKey: nodeKey, Purpose: queuereplica.Purpose,
			IssuedAt: uint64(time.Now().Unix()) - 10, NotAfter: uint64(time.Now().Unix()) + 6*86400}
		copy(c.Signature[:], ed25519.Sign(accountKeys[i], queuereplica.Message(c)))
		certs[i] = map[string]any{"genesis": h(c.Genesis[:]), "provider": h(c.Provider[:]), "node_key": h(c.NodeKey[:]),
			"purpose": c.Purpose, "issued_at": c.IssuedAt, "not_after": c.NotAfter, "signature": h(c.Signature[:])}
		certJSON, _ := json.Marshal(certs[i])
		if err := os.WriteFile(d+"/c.json", certJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		nodes[i] = &nodeProcess{dir: d}
	}
	defer func() {
		for _, n := range nodes {
			n.stop()
		}
	}()

	// A port can be taken by another process between its pick and the node's bind. A bind failure picks five new
	// ports and starts all five nodes again; the assertions below do not change.
	argsFor := func(i int) []string {
		d := nodes[i].dir
		args := []string{"--enable", "--chain-rpc", srv.URL, "--listen", addrs[i],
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
	for attempt := 1; ; attempt++ {
		bound := true
		for i := range nodes {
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
			break
		}
		for _, n := range nodes {
			n.stop()
		}
		if attempt == 5 {
			t.Fatal("the nodes could not bind after five sets of ports")
		}
		addrs = freeLoopbacks(t)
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
	send := func(label, payload string, extra ...string) string {
		payloadFile := filepath.Join(dir, "payload")
		if err := os.WriteFile(payloadFile, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--queue-id-hex", h(b.QueueID),
			"--consumer-key-file", consumerKey, "--deadline-block", "5000", "--replicas-file", replicasPath,
			"--bundle-file", bundle, "--chain", srv.URL, "--payload-file", payloadFile}
		var out bytes.Buffer
		err := runQueueSend(append(args, extra...), &out)
		t.Logf("%s: err=%v out=%q", label, err, out.String())
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		return out.String()
	}
	if out := send("all five up", "one", "--first-send"); !strings.Contains(out, "confirmed by 5 of 5") {
		t.Fatalf("expected five of five with all replicas up: %q", out)
	}
	nodes[4].stop()
	send("node 4 down", "two")
	send("node 4 still down", "three")
	nodes[4].start(t, bin)
	// No traffic at all: the restarted replica must repair itself (the start-up note, then the repair loop).
	time.Sleep(20 * time.Second)
	out := send("node 4 back, next send", "four")
	if !strings.Contains(out, "confirmed by 5 of 5") {
		t.Fatalf("the restarted replica did not catch up with no traffic; its log:\n%s", nodes[4].log())
	}

	// Receive and ack through the quorum, from the same replicas file as the send: each replica is asked with its
	// own lease. The consumer is the wallet's account (listed in the policy) and opens the entry with its key pair.
	producerShort := compositesig.ShortID(prodPub)
	// With --replicas-file the file names each replica's address, provider and lease: no --agent or --provider-hex.
	quorumArgs := []string{"--wallet", wallet, "--genesis-hex", h(genesis[:]), "--queue-id-hex", h(b.QueueID),
		"--producer-hex", h(producerShort[:]), "--bundle", bundle, "--chain-rpc", srv.URL, "--replicas-file", replicasPath}
	var recv bytes.Buffer
	if err := runQueueReceive(append(append([]string{}, quorumArgs...),
		"--consumer-private-file", consumerPriv, "--producer-pub-file", producerPub), &recv); err != nil {
		t.Fatalf("receive from the quorum: %v", err)
	}
	if !strings.Contains(recv.String(), base64.StdEncoding.EncodeToString([]byte("one"))) {
		t.Fatalf("receive did not open the first entry: %q", recv.String())
	}
	var ack bytes.Buffer
	if err := runQueueAck(append(append([]string{}, quorumArgs...), "--sequence", "1"), &ack); err != nil {
		t.Fatalf("ack at the quorum: %v", err)
	}
	t.Logf("receive: %q ack: %q", recv.String(), ack.String())
}
