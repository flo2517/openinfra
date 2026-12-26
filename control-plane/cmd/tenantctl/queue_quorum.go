package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueconsume"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuetls"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// defaultReplicaTimeout bounds the wait for each replica in a quorum read, so
// one slow replica cannot stall the consumer (ADR-060 Amendment 5).
const defaultReplicaTimeout = 10 * time.Second

var errNoAnswer = errors.New("no answer in time")

// quorumSource is where a quorum read gets its replicas: the owner's bundle,
// confirmed on chain (the same policy source as recovery), and addresses.
type quorumSource struct {
	bundlePath string
	chainURL   string
	pallet     string
	addresses  replicaList
	// replicasPath is --replicas-file: one lease per replica, from the same file as send. It replaces addresses.
	replicasPath string
	timeout      time.Duration
}

// useReplicasFile checks the flags for the file: a file names each replica's address and lease itself, so
// --lease-id and --replica are refused with it, and the read or ack then takes the lease of each replica.
func (src *quorumSource) useReplicasFile(f *queueFlags) error {
	if src.replicasPath == "" {
		return nil
	}
	if f.leaseID != 0 {
		return errors.New("--lease-id and --replicas-file cannot be combined: the file names the lease of each replica")
	}
	if len(src.addresses) > 0 {
		return errors.New("--replica and --replicas-file cannot be combined: the file names each replica")
	}
	if src.bundlePath == "" {
		return errors.New("--replicas-file needs --bundle: the replicas the file names are confirmed by the bundle")
	}
	f.perReplicaLease = true
	return nil
}

// replicasFor binds the replicas of the confirmed policy: from --replica addresses, or from --replicas-file.
// tls is true where the call dials every replica over TLS (receive and ack); the other calls stay on loopback.
func (src quorumSource) replicasFor(policy [][32]byte, tls bool) ([]replicaRef, error) {
	if src.replicasPath == "" {
		return bindReplicas(policy, src.addresses)
	}
	routes, err := loadReplicasFile(src.replicasPath)
	if err != nil {
		return nil, err
	}
	// Without TLS (dead-letter, recover) every replica must be on loopback, as --replica requires.
	seenAddr := map[string]bool{}
	for _, r := range routes {
		host, _, err := net.SplitHostPort(r.url)
		if err != nil {
			return nil, fmt.Errorf("--replicas-file: %w", err)
		}
		if ip := net.ParseIP(host); !tls && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("--replicas-file: replica %x address %s must be a loopback address: the tenant path has no TLS yet", r.entry.Provider[:4], r.url)
		}
		if seenAddr[r.url] {
			return nil, fmt.Errorf("--replicas-file: address %s is listed twice", r.url)
		}
		seenAddr[r.url] = true
	}
	return bindRoutes(policy, routes)
}

// bindRoutes matches a replicas file to the policy's replica set. Each policy replica has exactly one entry.
// Two entries that share a node key are tolerated only when both are off loopback: the TLS handshake counts
// the node key of each, so the second provider is unavailable on its own. A loopback replica has no handshake,
// so a shared key with a loopback entry refuses the file, as before.
func bindRoutes(policy [][32]byte, routes []replicaRoute) ([]replicaRef, error) {
	byProvider := map[[32]byte]replicaRoute{}
	ownerOfKey := map[[32]byte][32]byte{}
	remoteOf := map[[32]byte]bool{}
	for _, r := range routes {
		p := r.entry.Provider
		if _, dup := byProvider[p]; dup {
			return nil, fmt.Errorf("--replicas-file lists %x twice", p[:4])
		}
		rem := anyRemote([]replicaRef{{addr: r.url}})
		if other, dup := ownerOfKey[r.entry.Key]; dup {
			if !(rem && remoteOf[other]) {
				return nil, fmt.Errorf("--replicas-file: %x and %x share one node key; a node counts once", other[:4], p[:4])
			}
		} else {
			ownerOfKey[r.entry.Key] = p
		}
		byProvider[p] = r
		remoteOf[p] = rem
	}
	inPolicy := map[[32]byte]bool{}
	for _, id := range policy {
		inPolicy[id] = true
	}
	for p := range byProvider {
		if !inPolicy[p] {
			return nil, fmt.Errorf("--replicas-file names %x, which is not a replica of the policy", p[:4])
		}
	}
	out := make([]replicaRef, 0, len(policy))
	for _, id := range policy {
		r, ok := byProvider[id]
		if !ok {
			return nil, fmt.Errorf("the policy replica %x is not in --replicas-file", id[:4])
		}
		out = append(out, replicaRef{providerHex: hex.EncodeToString(id[:]), provider: id, addr: r.url, lease: r.lease})
	}
	return out, nil
}

// quorumReceive asks every replica for the next message and decides with
// queueconsume.Decide. replies[i] and responses[i] belong to replicas[i]. A
// replica that does not answer within the timeout counts as no answer, and
// the read goes on without it.
func quorumReceive(replicas []replicaRef, expected uint64, quorum int, queueID []byte, producer [32]byte,
	timeout time.Duration, call func(replicaRef) (*queuev1.ReceiveResponse, error)) (queueconsume.Result, []*queuev1.ReceiveResponse) {
	type got struct {
		i    int
		resp *queuev1.ReceiveResponse
		err  error
	}
	ch := make(chan got, len(replicas))
	for i, r := range replicas {
		go func(i int, r replicaRef) {
			resp, err := call(r)
			ch <- got{i, resp, err}
		}(i, r)
	}
	replies := make([]queueconsume.Reply, len(replicas))
	responses := make([]*queuev1.ReceiveResponse, len(replicas))
	for i, r := range replicas {
		replies[i] = queueconsume.Reply{Replica: r.providerHex, Err: errNoAnswer}
	}
	deadline := time.After(timeout)
	for n := 0; n < len(replicas); n++ {
		select {
		case g := <-ch:
			if g.err != nil {
				replies[g.i].Err = g.err
				continue
			}
			eh, err := receivedEntryHash(g.resp, queueID, producer)
			if err != nil {
				replies[g.i].Err = err
				continue
			}
			responses[g.i] = g.resp
			replies[g.i] = queueconsume.Reply{Replica: replicas[g.i].providerHex, Sequence: g.resp.Sequence, EntryHash: eh}
		case <-deadline:
			n = len(replicas) // stop waiting: the rest are no answer
		}
	}
	return queueconsume.Decide(expected, quorum, len(replicas), replies), responses
}

// receiveFrom is the call that asks one replica for the next message with the
// given flags.
func receiveFrom(f queueFlags, req *queuev1.ReceiveRequest) func(replicaRef) (*queuev1.ReceiveResponse, error) {
	return func(r replicaRef) (*queuev1.ReceiveResponse, error) {
		fr := f
		fr.agent = r.addr
		fr.providerHex = r.providerHex
		if r.lease != 0 {
			fr.leaseID = r.lease
		}
		var resp queuev1.ReceiveResponse
		if err := callQueue(&fr, "Receive", req, &resp); err != nil {
			return nil, err
		}
		return &resp, nil
	}
}

// ackFrom returns the ack sender for one replica. Every ack carries the entry
// hash the consumer delivered, and the node checks it against the stored entry
// (QA3b), so no receive is needed to take a lease. A refusal is the replica's
// answer: the next run retries it, and nothing is recorded for it.
func ackFrom(f queueFlags, queueBytes []byte, producer [32]byte) func(replicaRef, uint64, [32]byte, bool) error {
	return func(r replicaRef, seq uint64, want [32]byte, dead bool) error {
		fr := f
		fr.agent = r.addr
		fr.providerHex = r.providerHex
		if r.lease != 0 {
			fr.leaseID = r.lease
		}
		req := &queuev1.AckRequest{QueueId: queueBytes, ProducerKey: producer[:], Sequence: seq,
			EntryHash: want[:], DeadLetter: dead}
		var resp queuev1.AckResponse
		return callQueue(&fr, "Ack", req, &resp)
	}
}

// retryOwed sends each owed ack again. A replica that accepts is cleared from
// the debt; the rest stay owed.
func retryOwed(rec *consumerRecord, replicas []replicaRef,
	ack func(replicaRef, uint64, [32]byte, bool) error) error {
	byName := map[string]replicaRef{}
	for _, r := range replicas {
		byName[r.providerHex] = r
	}
	var still []owedAck
	for _, o := range rec.Owed {
		r, ok := byName[o.Replica]
		if !ok {
			return fmt.Errorf("replica %s owes the ack of sequence %d and has no --replica address", o.Replica, o.Sequence)
		}
		var want [32]byte
		if b, err := hex.DecodeString(o.EntryHash); err == nil && len(b) == 32 {
			copy(want[:], b)
		}
		if err := ack(r, o.Sequence, want, o.Dead); err != nil {
			still = append(still, o)
		}
	}
	rec.Owed = still
	return nil
}

// finishOwed retries the owed acks and saves the record. It never acks an
// opened entry: an entry the application has not acknowledged stays opened, so
// a crash after the handover cannot lose it (Amendment 5).
func finishOwed(recPath string, rec *consumerRecord, replicas []replicaRef,
	ack func(replicaRef, uint64, [32]byte, bool) error) error {
	if err := retryOwed(rec, replicas, ack); err != nil {
		return err
	}
	if rec.holdsNothing() {
		// QG243: an empty record is not written; a missing one stays missing until a real read.
		if _, err := os.Stat(recPath); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	return saveConsumerRecord(recPath, *rec)
}

// finishAck settles the opened entry with the replicas, after the owed acks. It
// acknowledges the entry, or with dead set dead-letters it. The record moves
// past the entry only once a write quorum accepted; replicas that did not
// accept are owed. Below a quorum the entry stays opened and nothing moves past
// it. Every change is saved before the function returns.
func finishAck(recPath string, rec *consumerRecord, replicas []replicaRef, quorum int, timeout time.Duration,
	ack func(replicaRef, uint64, [32]byte, bool) error, dead bool) error {
	if err := retryOwed(rec, replicas, ack); err != nil {
		return err
	}

	if rec.Delivered == nil {
		return saveConsumerRecord(recPath, *rec)
	}
	seq := rec.Delivered.Sequence
	var deliveredHash [32]byte
	if b, err := hex.DecodeString(rec.Delivered.EntryHash); err == nil && len(b) == 32 {
		copy(deliveredHash[:], b)
	}
	accepted := map[string]bool{}
	var reasons []string
	type res struct {
		name string
		err  error
	}
	ch := make(chan res, len(replicas))
	for _, r := range replicas {
		go func(r replicaRef) { ch <- res{r.providerHex, ack(r, seq, deliveredHash, dead)} }(r)
	}
	deadline := time.After(timeout)
	for n := 0; n < len(replicas); n++ {
		select {
		case g := <-ch:
			if g.err == nil {
				accepted[g.name] = true
			} else {
				reasons = append(reasons, g.name+": "+g.err.Error())
			}
		case <-deadline:
			n = len(replicas)
		}
	}
	if len(accepted) < quorum {
		if err := saveConsumerRecord(recPath, *rec); err != nil {
			return err
		}
		if first, ok := listedRefusal(reasons, quorum, len(replicas)); ok {
			return fmt.Errorf("%s; sequence %d stays opened; replicas said: %s", first, seq, strings.Join(reasons, "; "))
		}
		return fmt.Errorf("sequence %d is opened and acknowledged by %d of %d replicas; below the write quorum of %d; it stays opened, and the next run finishes it; replicas said: %s",
			seq, len(accepted), len(replicas), quorum, strings.Join(reasons, "; "))
	}
	var moved error
	if dead {
		moved = rec.deadLetter(seq)
	} else {
		moved = rec.acknowledge(seq)
	}
	if moved != nil {
		return moved
	}
	// Only a settle that reached a write quorum moves the consumer to quorum
	// mode, and nothing moves it back (ADR-060 Amendment 5).
	rec.Quorum = true
	for _, r := range replicas {
		if !accepted[r.providerHex] {
			rec.Owed = append(rec.Owed, owedAck{Sequence: seq, Replica: r.providerHex,
				EntryHash: hex.EncodeToString(deliveredHash[:]), Dead: dead})
		}
	}
	return saveConsumerRecord(recPath, *rec)
}

// agreeingWith returns the replicas whose answer has the chosen answer's
// sequence and entry hash, the chosen one first.
func agreeingWith(responses []*queuev1.ReceiveResponse, queueID []byte, producer [32]byte, chosen int) []int {
	want, err := receivedEntryHash(responses[chosen], queueID, producer)
	if err != nil {
		return nil
	}
	out := []int{chosen}
	for i, r := range responses {
		if i == chosen || r == nil || r.Sequence != responses[chosen].Sequence {
			continue
		}
		if h, err := receivedEntryHash(r, queueID, producer); err == nil && h == want {
			out = append(out, i)
		}
	}
	return out
}

// firstOpenable returns the first index in idx whose answer opens, or -1.
func firstOpenable(responses []*queuev1.ReceiveResponse, idx []int, open func(*queuev1.ReceiveResponse) error) int {
	for _, i := range idx {
		if responses[i] != nil && open(responses[i]) == nil {
			return i
		}
	}
	return -1
}

// readNoticeWriter is the command's error output: the reader-start notice goes
// there, so it cannot be read as a message.
var readNoticeWriter io.Writer = os.Stderr

// receiveQuorum runs the quorum read for the consumer. It delivers only on a
// write quorum, records nothing and acks nothing otherwise.
func receiveQuorum(out io.Writer, f *queueFlags, queueBytes []byte, req *queuev1.ReceiveRequest, src quorumSource,
	sk *hybridkem.PrivateKey, pinned []byte) error {
	producer := [32]byte(req.ProducerKey)
	pol, err := recoverPolicyLoader(src.bundlePath, src.chainURL, src.pallet, queueBytes)
	if err != nil {
		return fmt.Errorf("refusing: the replica set and quorum are not confirmed by the finalized chain: %w", err)
	}
	if err := setReplicaDial(f, src, pol.replicas); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	replicas, err := src.replicasFor(pol.replicas, f.dial != nil)
	if err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	recPath := consumerRecordPath(f.wallet, queueBytes)
	if err := requireRecordAfterRotation(f.wallet, recPath, f.firstRead, rotatedOnChainCheck(f)); err != nil {
		return err
	}
	fresh := recordIsNew(recPath)
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	// Owed acks come first. An opened entry is never acked here: it is handed
	// over again from the record, or dead-lettered at max_receives (Amendment 5).
	if err := finishOwed(recPath, &rec, replicas, ackFrom(*f, queueBytes, producer)); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	if rec.Delivered != nil {
		if err := handleOpened(out, f, queueBytes, producer, recPath, &rec, replicas, pol, src, sk, pinned); err != nil {
			return err
		}
		return markQuorum(recPath, queueBytes, producer)
	}
	expected := rec.AckedSequence + 1
	// A read takes no lease and counts no receive (Amendment 5, QA1): visibility
	// zero is a peek on the node. The lease is taken at the ack.
	req.VisibilityBlocks = 0
	d, responses := quorumReceive(replicas, expected, pol.quorum, queueBytes, producer, src.timeout,
		receiveFrom(*f, req))
	// A reader with no record starts at the quorum's sequence when the replicas
	// have freed the entries before it (ADR-084 Amendment 5). A reader with a
	// record that finds a gap is not started: it is refused below, as before.
	var start uint64
	if fresh && d.Verdict == queueconsume.Refuse {
		if n, ok := startSequence(responses, pol.quorum); ok && n > expected {
			start = n
			d, responses = quorumReceive(replicas, n, pol.quorum, queueBytes, producer, src.timeout,
				receiveFrom(*f, req))
		}
	}
	switch d.Verdict {
	case queueconsume.Deliver:
		// QA2: open from the first agreeing replica whose body and signature
		// verify, not from whichever agreed first. A replica with the right
		// header and a wrong body must not block the read.
		i := firstOpenable(responses, agreeingWith(responses, queueBytes, producer, d.Chosen), func(r *queuev1.ReceiveResponse) error {
			_, err := openReceived(r, queueBytes, producer, pinned, sk)
			return err
		})
		if i < 0 {
			if start > 0 {
				// The refusal names the skip of the entry this reader starts at. Nothing is saved here.
				if err := rec.startAt(start); err != nil {
					return fmt.Errorf("refused: %w", err)
				}
			}
			return refuseUnopened(rec, d, responses, queueBytes, producer, pinned, sk)
		}
		if err := recordAndOpen(out, recPath, queueBytes, producer, responses[i], pinned, sk, start); err != nil {
			return err
		}
		return markQuorum(recPath, queueBytes, producer)
	case queueconsume.NotDelivered:
		if first, ok := listedRefusal(d.Refused, pol.quorum, len(replicas)); ok {
			return fmt.Errorf("%s; %s", first, d.Detail)
		}
		return fmt.Errorf("not delivered: %s; replicas that disagree: %v; nothing is recorded or acknowledged", d.Detail, d.Disagree)
	default:
		if first, ok := listedRefusal(d.Refused, pol.quorum, len(replicas)); ok {
			return fmt.Errorf("%s; %s", first, d.Detail)
		}
		if len(d.Refused) > 0 {
			return fmt.Errorf("refused: %s; replicas said: %s", d.Detail, strings.Join(d.Refused, "; "))
		}
		return fmt.Errorf("refused: %s", d.Detail)
	}
}

// notAListed is the node's refusal for a key that is not on the queue's consumer list (ADR-060 Amendment 2, E4 and
// the reader list). A removed reader gets this text from the nodes, so it is named first, not as a missing message.
const notAListed = "caller is not a listed consumer of this queue"

// listedRefusal gives the first line of a refusal when a quorum of the replicas said the key is not listed: the key
// was removed from the list, and that is the reason, whatever else the replicas said. reasons are "replica: error"
// lines, as the quorum read keeps them. It reports false when fewer than a quorum said so.
func listedRefusal(reasons []string, quorum, total int) (string, bool) {
	n := 0
	for _, r := range reasons {
		if strings.Contains(r, notAListed) {
			n++
		}
	}
	if n == 0 || n < quorum {
		return "", false
	}
	return fmt.Sprintf("refused: %s: %d of %d replicas refuse this key because it is no longer on the queue's list, so it was removed and cannot read this queue", notAListed, n, total), true
}

// handleOpened deals with an entry the consumer opened and has not acknowledged
// (a crash after the handover, or the application never acked). Below
// max_receives it is handed over again from the record, and the count is saved
// before the handover. At max_receives it is dead-lettered at a write quorum.
func handleOpened(out io.Writer, f *queueFlags, queueBytes []byte, producer [32]byte, recPath string,
	rec *consumerRecord, replicas []replicaRef, pol recoverPolicy, src quorumSource,
	sk *hybridkem.PrivateKey, pinned []byte) error {
	limit := pol.maxReceives
	if limit == 0 {
		limit = defaultMaxReceives
	}
	seq := rec.Delivered.Sequence
	if rec.Delivered.Unopened {
		// The consumer already asked to skip this entry, and the settle did not reach a quorum: finish it.
		if err := settleSkip(out, recPath, rec, replicas, pol.quorum, src, ackFrom(*f, queueBytes, producer)); err != nil {
			return fmt.Errorf("refused: %w", err)
		}
		return nil
	}
	if rec.Attempts >= uint32(limit) {
		if err := finishAck(recPath, rec, replicas, pol.quorum, src.timeout, ackFrom(*f, queueBytes, producer), true); err != nil {
			return fmt.Errorf("refused: %w", err)
		}
		fmt.Fprintf(out, "dead-lettered: sequence %d after %d deliveries without an ack; it was not processed and the chain moves on\n", seq, limit)
		return nil
	}
	var want [32]byte
	if b, err := hex.DecodeString(rec.Delivered.EntryHash); err == nil && len(b) == 32 {
		copy(want[:], b)
	}
	req := &queuev1.ReceiveRequest{QueueId: queueBytes, ProducerKey: producer[:], VisibilityBlocks: 0}
	read := receiveFrom(*f, req)
	var reasons []string
	for _, r := range replicas {
		resp, err := read(r)
		if err != nil {
			reasons = append(reasons, r.providerHex+": "+err.Error())
			continue
		}
		if resp == nil || resp.Sequence != seq {
			reasons = append(reasons, fmt.Sprintf("%s: does not hold sequence %d", r.providerHex, seq))
			continue
		}
		if h, err := receivedEntryHash(resp, queueBytes, producer); err != nil || h != want {
			reasons = append(reasons, fmt.Sprintf("%s: returns a different entry for sequence %d", r.providerHex, seq))
			continue
		}
		plaintext, err := openReceived(resp, queueBytes, producer, pinned, sk)
		if err != nil {
			reasons = append(reasons, r.providerHex+": the entry does not open: "+err.Error())
			continue
		}
		rec.Attempts++
		if err := saveConsumerRecord(recPath, *rec); err != nil {
			return fmt.Errorf("record the handover; nothing printed: %w", err)
		}
		return writeOpened(out, seq, plaintext)
	}
	return handoverRefusal(seq, pol.quorum, len(replicas), reasons)
}

// handoverRefusal is the refusal of a handover that no replica completed. A removed reader is named first; otherwise
// the refusal says the replicas do not hold the entry, with each replica's reason.
func handoverRefusal(seq uint64, quorum, total int, reasons []string) error {
	if first, ok := listedRefusal(reasons, quorum, total); ok {
		return fmt.Errorf("%s; sequence %d stays opened; replicas said: %s", first, seq, strings.Join(reasons, "; "))
	}
	return fmt.Errorf("refused: sequence %d is opened and no replica returns it; it stays opened; replicas said: %s",
		seq, strings.Join(reasons, "; "))
}

// ackQuorum is the quorum form of queue ack: it acknowledges the opened sequence
// at every replica of the confirmed policy, and settles owed acks first.
func ackQuorum(out io.Writer, f *queueFlags, queueBytes []byte, producer [32]byte, sequence uint64, src quorumSource) error {
	pol, err := recoverPolicyLoader(src.bundlePath, src.chainURL, src.pallet, queueBytes)
	if err != nil {
		return fmt.Errorf("refusing: the replica set and quorum are not confirmed by the finalized chain: %w", err)
	}
	if err := setReplicaDial(f, src, pol.replicas); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	replicas, err := src.replicasFor(pol.replicas, f.dial != nil)
	if err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	recPath := consumerRecordPath(f.wallet, queueBytes)
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return err
	}
	if rec.Delivered == nil || rec.Delivered.Sequence != sequence {
		return fmt.Errorf("sequence %d was not opened by this consumer; open it with --consumer-private-file and --producer-pub-file first", sequence)
	}
	if rec.Delivered.Unopened {
		return errSkipNotFinished(sequence)
	}
	if err := finishAck(recPath, &rec, replicas, pol.quorum, src.timeout, ackFrom(*f, queueBytes, producer), false); err != nil {
		return err
	}
	fmt.Fprintf(out, "acknowledged sequence %d; owed acks: %d\n", sequence, len(rec.Owed))
	return nil
}

// markQuorum records that this consumer read through its policy. It is called
// only after a quorum read succeeded. A refused read never sets the flag, and
// nothing clears it (ADR-060 Amendment 5).
func markQuorum(recPath string, queueBytes []byte, producer [32]byte) error {
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return err
	}
	if rec.Quorum {
		return nil
	}
	rec.Quorum = true
	return saveConsumerRecord(recPath, rec)
}

// replicaDial is the transport for one replica of the confirmed policy.
type replicaDial func(addr string, provider [32]byte) (credentials.TransportCredentials, error)

// newReplicaDial builds the dialer for a quorum read or ack: TLS off loopback, with the replica's certificate checked
// under the provider's present key at the finalized head and the policy's replica set, exactly as send checks it.
func newReplicaDial(chainURL string, genesis [32]byte, replicaSet [][32]byte) (replicaDial, error) {
	endpoints, err := tenantclient.ParseEndpoints(chainURL)
	if err != nil {
		return nil, fmt.Errorf("--chain-rpc: %w", err)
	}
	if err := checkChainTrust(endpoints, false, os.Stderr); err != nil {
		return nil, err
	}
	// The node behind --chain-rpc must be the chain the command was given (as send checks it): receive and ack
	// read the policy's record and the leases from it, so a node of another chain must be refused here.
	if err := checkRPCGenesis(queueregistry.NewHTTPRPC(endpoints[0]), genesis); err != nil {
		return nil, err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	reg, err := blockchainbridge.NewReadOnlyRegistrar(rpc)
	if err != nil {
		return nil, err
	}
	reader := queuequorum.RegistrarReader{R: reg}
	presentKeyAt := func(ctx context.Context, p [32]byte) ([32]byte, error) {
		head, err := reader.R.ReadHead(ctx)
		if err != nil {
			return [32]byte{}, err
		}
		return reader.R.PresentKeyAt(ctx, head, p)
	}
	keys := newNodeKeys()
	return func(addr string, provider [32]byte) (credentials.TransportCredentials, error) {
		p := provider
		creds, err := replicaCredentials(addr, queuetls.Expect{
			Genesis: genesis, ReplicaSet: replicaSet, Provider: &p,
			PresentKey: func(x [32]byte) ([32]byte, error) { return presentKeyAt(context.Background(), x) },
			Now:        time.Now,
		})
		if err != nil {
			return nil, err
		}
		return countedCredentials{TransportCredentials: creds, keys: keys, provider: provider}, nil
	}, nil
}

// setReplicaDial makes the quorum's calls TLS to every replica off loopback, checked as send checks them.
// Without a chain endpoint there is nothing to check a certificate against, so no dialer is set: the replicas
// must then all be on loopback, which the replicas-file guard enforces.
func setReplicaDial(f *queueFlags, src quorumSource, replicaSet [][32]byte) error {
	if src.chainURL == "" {
		return nil
	}
	genesis, err := queueHex32("--genesis-hex", f.genesisHex)
	if err != nil {
		return err
	}
	dial, err := newReplicaDial(src.chainURL, genesis, replicaSet)
	if err != nil {
		return err
	}
	f.dial = dial
	f.signChainURL = src.chainURL
	return nil
}

// startNotice is what a reader with no record is told when it starts above
// sequence 1. A replica answers its first entry that this account has not
// settled, so the entries before start may be freed, or may be entries this
// account acknowledged itself before its record was lost. The reader cannot tell
// the two apart, so the notice names both and the record's path.
func startNotice(recPath string, producer [32]byte, start uint64) string {
	return fmt.Sprintf("notice: there was no read record for this queue at %s, so this reader starts at sequence %d of producer %x. "+
		"The replicas no longer offer it the entries before that one, and they are not delivered to it. "+
		"For a reader added to the queue later, those entries were freed. "+
		"If this account has read this queue before, its read record is LOST: the entries it acknowledged are not delivered again, "+
		"and one it opened without acknowledging is delivered a second time\n", recPath, start, producer)
}

// startSequence is where a reader with no record starts when the replicas have
// freed the entries before it: the write quorum-th highest sequence any replica
// answered. Fewer answers than a quorum give none. One replica that answers
// higher than the rest cannot move it, because the start needs a quorum of
// answers at or above it.
func startSequence(responses []*queuev1.ReceiveResponse, quorum int) (uint64, bool) {
	var seqs []uint64
	for _, r := range responses {
		if r != nil {
			seqs = append(seqs, r.Sequence)
		}
	}
	if quorum < 1 || len(seqs) < quorum {
		return 0, false
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] > seqs[j] })
	return seqs[quorum-1], true
}

// recordIsNew reports whether the reader has no consumer record yet.
func recordIsNew(recPath string) bool {
	_, err := os.Stat(recPath)
	return os.IsNotExist(err)
}
