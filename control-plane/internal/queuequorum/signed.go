package queuequorum

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrSignedDisabled is returned while signed replication is off. It is the default.
var ErrSignedDisabled = errors.New("signed replication is disabled (off by default)")

// The ADR-084 rule 6 profile: W=3 of R=5. The signed producer accepts no other.
const (
	SignedReplicas = 5
	SignedW        = 3
)

// Limits. DefaultReplicaTimeout bounds one replica's call (QG52). MaxWaiting bounds the entries
// one replica may hold at once, in flight or waiting in its lane (QG60): past it the replica is
// reported as behind at once. StallLimit is how long the finalized head may stay where it is
// before the producer refuses to vote (QG59).
const (
	DefaultReplicaTimeout = 10 * time.Second
	MaxWaiting            = 16
	StallLimit            = 2 * time.Minute
	// MaxClockSkew bounds how far the producer's clock and the finalized block's time may differ
	// on every append (QG63). A head whose time stands still shows up here too.
	MaxClockSkew   = 5 * time.Minute
	keyReadTimeout = 3 * time.Second
)

// SignedReplica is one queue node reached over gRPC. A reply counts only when ConfirmAppend
// verifies its signature under the provider the replica set names (ADR-084 amendment 1,
// QG26, QG47).
type SignedReplica struct {
	Name   string
	Client queuev1.QueueServiceClient
	// Key is the node key the replica set lists; Provider the account whose certificate
	// names it. Cert is verified on every append under the provider's present key (QG27).
	Key      [32]byte
	Provider [32]byte
	Cert     queuereplica.Certificate
	// Unavailable is the reason this replica cannot vote at all, found when the list was
	// resolved (a stale entry, or no client for its address). It stays in the set: R is never
	// lowered (QG62).
	Unavailable error
}

// KeyReader reads the present keys of several accounts at one finalized head (QG59). It returns
// the head's block number with the keys, so the producer can see whether the head moves. An
// account that signs for itself has no entry of its own: the reader fills it in.
type KeyReader interface {
	KeysAtFinalized(ctx context.Context, accounts [][32]byte) (height uint64, keys map[[32]byte][32]byte, err error)
}

// SignedProducer writes to R signed replicas with write quorum W, pinned per provider. Each
// replica has one lane (QG56): an entry is sent to a replica only after the previous call to it
// has returned, bounded by one timeout, and at most MaxWaiting entries are held per replica (QG60).
type SignedProducer struct {
	// inflight counts the replica calls Append started, including those still running after
	// Append returned at its quorum (QG66). Drain waits for them.
	inflight   sync.WaitGroup
	Genesis    [32]byte
	QueueID    []byte
	Owner      [32]byte
	Commitment [32]byte // the queue's registry commitment, recomputed from the list (QG61)
	Version    uint32
	Replicas   []SignedReplica
	W          int
	Pins       *Pins
	Reader     SnapshotReader
	Timeout    time.Duration
	now        func() time.Time

	mu         sync.Mutex
	lastHeight uint64
	lastMove   time.Time
	pending    map[string]*atomic.Int32

	// laneMu guards tails and behind. tails[name] is the done channel of the newest entry sent
	// to that replica: the next entry's call waits for it. behind[name] is set once a call
	// to the replica failed or an entry was dropped; the replica then gets no more entries from
	// this producer until it is repaired, so the order it stores never has a gap.
	laneMu  sync.Mutex
	tails   map[string]chan struct{}
	tailSeq map[string]uint64 // the sequence of the entry each tail belongs to
	// open[name] holds the sequences sent or waiting to a replica whose send has not concluded: any of them
	// may be the one the replica lacks, so the earliest of them is the gap when the replica falls behind.
	open   map[string]map[uint64]bool
	behind map[string]bool
	// gap[name] is the first sequence a behind replica still lacks. resending[name] is set while a
	// resender goroutine works on it. recent holds the latest RecentEntries entries, so a resend can
	// send them again in order, and lastSeq is the newest sequence sent.
	gap       map[string]uint64
	resending map[string]bool
	recent    map[uint64]recentEntry
	lastSeq   uint64
	// resendMin and resendMax bound the wait between two resend attempts.
	resendMin time.Duration
	resendMax time.Duration
}

// SignedResult names what happened to each replica (QG54, QG57).
type SignedResult struct {
	Acked  []string // only replicas whose own signature verified
	Forked []string // a replica answered AlreadyExists: a second entry at this sequence
	Failed map[string]error
	// Pending names the replicas whose call was still running when Append returned at its quorum
	// (QG75). They are neither confirmed nor failed here; they may still confirm later.
	Pending []string

	// late holds what Settle needs to read the calls still running after Append returned (QG75).
	late *lateCalls
}

// lateCalls is the channel the replica calls answer on, and the names still owed an answer.
type lateCalls struct {
	results <-chan asked
	owed    map[string]bool
	started []string
}

// NewSignedProducer builds the signed producer only when enabled, and only with pins bound to
// this chain, queue and version (QG37, QG58) and a key reader (QG27). It refuses any set that is
// not the W=3 of R=5 profile, a repeated name or node key, a certificate for another key, provider
// or chain, and a set with fewer distinct providers than W (QG53, QG54).
func NewSignedProducer(enabled bool, genesis [32]byte, queueID []byte, owner, commitment [32]byte, version uint32, replicas []SignedReplica, w int, pins *Pins, reader SnapshotReader) (*SignedProducer, error) {
	if !enabled {
		return nil, ErrSignedDisabled
	}
	if pins == nil {
		return nil, errors.New("signed producer needs its pin file open (QG37)")
	}
	if !pins.Binds(genesis, queueID, version) {
		return nil, errors.New("the pin file is bound to another chain, queue or version (QG58)")
	}
	if reader == nil {
		return nil, errors.New("signed producer needs a finalized snapshot reader (QG27, QG59)")
	}
	if len(replicas) != SignedReplicas || w != SignedW {
		return nil, fmt.Errorf("the signed profile is W=%d of R=%d (ADR-084 rule 6), got W=%d of R=%d", SignedW, SignedReplicas, w, len(replicas))
	}
	names := map[string]bool{}
	providers := map[[32]byte]bool{}
	pending := map[string]*atomic.Int32{}
	tails := map[string]chan struct{}{}
	for _, r := range replicas {
		if r.Client == nil && r.Unavailable == nil {
			return nil, fmt.Errorf("replica %s has no client and no reason (QG62)", r.Name)
		}
		if names[r.Name] {
			return nil, fmt.Errorf("replica name %q is listed twice (QG53)", r.Name)
		}
		names[r.Name] = true
		if r.Cert.NodeKey != r.Key || r.Cert.Provider != r.Provider || r.Cert.Genesis != genesis {
			return nil, fmt.Errorf("replica %s: its certificate names another key, provider or chain (QG27)", r.Name)
		}
		// A node key may be listed for two providers: ConfirmAppend counts it only for the provider
		// the node signs for (QG62).
		if providers[r.Provider] {
			return nil, fmt.Errorf("replica %s: its provider is listed twice (QG53)", r.Name)
		}
		providers[r.Provider] = true
		pending[r.Name] = new(atomic.Int32)
	}
	if len(providers) < w {
		return nil, fmt.Errorf("the set has %d distinct providers, fewer than W=%d: it could never confirm (QG54)", len(providers), w)
	}
	return &SignedProducer{Genesis: genesis, QueueID: append([]byte(nil), queueID...), Owner: owner, Commitment: commitment,
		Version: version, Replicas: replicas, W: w, Pins: pins, Reader: reader, Timeout: DefaultReplicaTimeout, now: time.Now,
		pending: pending, tails: tails, tailSeq: map[string]uint64{}, open: map[string]map[uint64]bool{},
		behind: map[string]bool{}, gap: map[string]uint64{},
		resending: map[string]bool{}, recent: map[uint64]recentEntry{},
		resendMin: 100 * time.Millisecond, resendMax: 30 * time.Second}, nil
}

// CheckClock refuses to run when the producer's clock and the finalized block's time differ by
// more than maxSkew (QG-wanted, 23:50). A stopped clock would accept ended certificates.
func (p *SignedProducer) CheckClock(chainTime time.Time, maxSkew time.Duration) error {
	d := p.now().Sub(chainTime)
	if d < 0 {
		d = -d
	}
	if d > maxSkew {
		return fmt.Errorf("the producer's clock is %s away from the finalized block's time: refusing to run", d)
	}
	return nil
}

// asked is one replica's answer, sent to the producer's collector.
type asked struct {
	name  string
	reply queuestore.ReplicaReply
}

// Append sends the entry to the replicas and returns as soon as ConfirmAppend finds W providers
// with a valid signed durable, caught-up confirmation (QG52). A replica whose lane is full or
// whose previous call is still in flight is reported as behind (QG56, QG60). Nothing is sent when
// the entry is not this queue's (QG58), its ciphertext does not match, the finalized keys cannot be
// read at one head, or the head has stopped moving (QG59).
func (p *SignedProducer) Append(ctx context.Context, e queueentry.Entry, producerPub, signature, ciphertext []byte) (SignedResult, error) {
	res := SignedResult{Failed: map[string]error{}}
	if err := e.Validate(); err != nil {
		return res, err
	}
	if !bytes.Equal(e.QueueID, p.QueueID) {
		return res, errors.New("the entry is for another queue; the pins of this queue refuse it (QG58)")
	}
	if sha256.Sum256(ciphertext) != e.CiphertextHash {
		return res, errors.New("ciphertext does not match ciphertext_hash; nothing was sent")
	}
	if e.Sequence > 1 && !p.Pins.HasVersion() && !p.Pins.NewVersionAllowed() {
		return res, errors.New("this version has no pins yet and the entry is above sequence 1: a new version needs its explicit act (QG58)")
	}
	entryHash, err := queueentry.EntryHash(e)
	if err != nil {
		return res, err
	}

	// QG59, QG61, QG63: every key, the queue record and the block time at one finalized head.
	accounts := make([][32]byte, 0, len(p.Replicas))
	for _, r := range p.Replicas {
		accounts = append(accounts, r.Provider)
	}
	readCtx, cancel := context.WithTimeout(ctx, keyReadTimeout)
	snap, err := p.Reader.Read(readCtx, accounts, p.Owner, queueIDHash(p.Owner, p.QueueID))
	cancel()
	if err != nil {
		return res, fmt.Errorf("finalized read not available: nothing was sent: %w", err)
	}
	if err := p.checkSnapshot(snap); err != nil {
		return res, err
	}
	keys := snap.Keys

	now := p.now()
	req := &queuev1.AppendRequest{
		QueueId:            e.QueueID,
		ProducerKey:        e.ProducerKey[:],
		Sequence:           e.Sequence,
		PrevEntryHash:      e.PrevEntryHash[:],
		Group:              e.Group,
		PayloadHash:        e.PayloadHash[:],
		CiphertextHash:     e.CiphertextHash[:],
		Deadline:           e.Deadline,
		CompositePublicKey: producerPub,
		ProducerSignature:  signature,
		Ciphertext:         ciphertext,
	}
	refs := make([]queuestore.ReplicaRef, 0, len(p.Replicas))
	for _, r := range p.Replicas {
		refs = append(refs, queuestore.ReplicaRef{Key: r.Key, Provider: r.Provider})
	}

	results := make(chan asked, len(p.Replicas))
	p.remember(e.Sequence, req, entryHash)
	callCtx := context.WithoutCancel(ctx) // a caller's cancel does not stop a node from storing
	started := 0
	var startedNames []string
	for _, r := range p.Replicas {
		if r.Unavailable != nil {
			res.Failed[r.Name] = r.Unavailable
			continue
		}
		if err := p.checkReplica(r, keys, now); err != nil {
			res.Failed[r.Name] = err
			continue
		}
		started++
		startedNames = append(startedNames, r.Name)
		// The place in the replica's order is taken here, in Append's own order, not in the goroutine:
		// goroutines start in no fixed order, so the entries would otherwise reach the replica shuffled.
		prev, mine, prevSeq := p.reserveLane(r.Name, e.Sequence)
		p.inflight.Add(1)
		go func(r SignedReplica) {
			defer p.inflight.Done()
			p.sendOne(callCtx, r, req, entryHash, e.Sequence, results, prev, mine, prevSeq, false)
		}(r)
	}

	var replies []queuestore.ReplicaReply
	answered := map[string]bool{}
	for n := 0; n < started; n++ {
		select {
		case a := <-results:
			answered[a.name] = true
			replies = append(replies, a.reply)
			switch {
			case a.reply.Err != nil && status.Code(a.reply.Err) == codes.AlreadyExists:
				res.Forked = append(res.Forked, a.name)
				res.Failed[a.name] = a.reply.Err
			case a.reply.Err != nil:
				res.Failed[a.name] = a.reply.Err
			case !p.signatureVerifies(a.name, a.reply):
				res.Failed[a.name] = errors.New("reply signature does not verify under the replica's node key (QG57)")
			default:
				res.Acked = append(res.Acked, a.name)
			}
			if queuestore.ConfirmAppend(p.W, p.Genesis, refs, entryHash, e.Sequence, replies) == nil {
				res.Pending = pendingNames(startedNames, answered)
				attachLate(&res, results, startedNames, answered)
				sortResult(&res)
				return res, nil
			}
		case <-ctx.Done():
			res.Pending = pendingNames(startedNames, answered)
			attachLate(&res, results, startedNames, answered)
			sortResult(&res)
			return res, fmt.Errorf("%w: caller stopped after %d of %d replies: %v", queuestore.ErrNoQuorum, len(replies), started, ctx.Err())
		}
	}
	res.Pending = pendingNames(startedNames, answered)
	attachLate(&res, results, startedNames, answered)
	sortResult(&res)
	return res, fmt.Errorf("%w: %d valid signed confirmations, need %d; failed %s; forked %v",
		queuestore.ErrNoQuorum, len(res.Acked), p.W, failedNames(res.Failed), res.Forked)
}

// attachLate keeps the channel of the calls that have not answered, so Settle can read them.
func attachLate(res *SignedResult, results <-chan asked, started []string, answered map[string]bool) {
	owed := map[string]bool{}
	for _, n := range started {
		if !answered[n] {
			owed[n] = true
		}
	}
	if len(owed) > 0 {
		res.late = &lateCalls{results: results, owed: owed, started: started}
	}
}

// Settle reads the replies of the calls still running when Append returned, for up to wait, and
// moves each one to Acked or Failed (QG75). A call that does not answer in time stays in Pending,
// and the caller reports it as timed out, not as a failure. Settle changes no quorum decision: a
// late reply counts as a vote only in the result, never as a second write.
func (p *SignedProducer) Settle(res *SignedResult, wait time.Duration) {
	if res.late == nil {
		return
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for len(res.late.owed) > 0 {
		select {
		case a := <-res.late.results:
			if !res.late.owed[a.name] {
				continue
			}
			delete(res.late.owed, a.name)
			p.classify(res, a)
		case <-deadline.C:
			res.Pending = owedNames(res.late.started, res.late.owed)
			return
		}
	}
	res.Pending = nil
}

// classify records one reply in the result, with the rules Append uses.
func (p *SignedProducer) classify(res *SignedResult, a asked) {
	switch {
	case a.reply.Err != nil && status.Code(a.reply.Err) == codes.AlreadyExists:
		res.Forked = append(res.Forked, a.name)
		res.Failed[a.name] = a.reply.Err
	case a.reply.Err != nil:
		res.Failed[a.name] = a.reply.Err
	case !p.signatureVerifies(a.name, a.reply):
		res.Failed[a.name] = errors.New("reply signature does not verify under the replica's node key (QG57)")
	default:
		res.Acked = append(res.Acked, a.name)
	}
	sortResult(res)
}

// owedNames lists, in start order, the replicas that still owe an answer.
func owedNames(started []string, owed map[string]bool) []string {
	var out []string
	for _, n := range started {
		if owed[n] {
			out = append(out, n)
		}
	}
	return out
}

// pendingNames lists the started replicas that had not answered yet.
func pendingNames(started []string, answered map[string]bool) []string {
	var out []string
	for _, n := range started {
		if !answered[n] {
			out = append(out, n)
		}
	}
	return out
}

// Drain waits up to wait for the replica calls Append left running after it reached its quorum
// (QG66). A caller that exits before Drain returns cuts those calls; each has its own time limit.
func (p *SignedProducer) Drain(wait time.Duration) bool {
	done := make(chan struct{})
	go func() {
		p.inflight.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(wait):
		return false
	}
}

// RecentEntries is how many of the producer's latest entries it keeps to send again to a replica
// that missed one. An older gap is left to the node's own repair.
const RecentEntries = 64

type recentEntry struct {
	seq  uint64
	req  *queuev1.AppendRequest
	hash [32]byte
}

// reserveLane gives the next entry its place in the replica's order: prev is the done channel of
// the entry before it (nil for the first), mine is closed when this entry's send ends.
func (p *SignedProducer) reserveLane(name string, seq uint64) (prev, mine chan struct{}, prevSeq uint64) {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	prev, prevSeq = p.tails[name], p.tailSeq[name]
	mine = make(chan struct{})
	p.tails[name] = mine
	p.tailSeq[name] = seq
	if p.open[name] == nil {
		p.open[name] = map[uint64]bool{}
	}
	p.open[name][seq] = true
	return prev, mine, prevSeq
}

// settle forgets an entry whose send to the replica has concluded.
func (p *SignedProducer) settle(name string, seq uint64) {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	delete(p.open[name], seq)
}

// earliestOpen is the earliest entry whose send to the replica has not concluded, or fallback when there is none.
// A replica that misses an entry lacks it, and every entry after it, so the earliest open one is the gap.
func (p *SignedProducer) earliestOpen(name string, fallback uint64) uint64 {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	earliest, found := fallback, false
	for seq := range p.open[name] {
		if !found || seq < earliest {
			earliest, found = seq, true
		}
	}
	return earliest
}

// remember keeps the entry for a resend and drops the ones that have left the buffer.
func (p *SignedProducer) remember(seq uint64, req *queuev1.AppendRequest, hash [32]byte) {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	p.recent[seq] = recentEntry{seq: seq, req: req, hash: hash}
	if seq > p.lastSeq {
		p.lastSeq = seq
	}
	for s := range p.recent {
		if s+RecentEntries <= seq {
			delete(p.recent, s)
		}
	}
}

// markBehind records that the replica missed the entry seq, so it gets no more live entries until a
// resend has delivered the gap. It starts the resender for the replica if none runs.
func (p *SignedProducer) markBehind(name string, seq uint64) {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	if !p.behind[name] {
		p.behind[name] = true
		p.gap[name] = seq
	} else if seq < p.gap[name] {
		p.gap[name] = seq
	}
	if !p.resending[name] {
		p.resending[name] = true
		go p.resend(name)
	}
}

func (p *SignedProducer) isBehind(name string) bool {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	return p.behind[name]
}

// nextToResend names the entry the resender sends next. When the gap is still in the buffer that
// is the gap itself. When it has left the buffer, the oldest entry kept is a probe: the replica
// confirms it only if it holds every entry before it, because a chain has no holes, so the gap
// then moves up to it. The node's own repair fills the older entries. It returns false, and stops
// the resender, once the replica is no longer behind.
func (p *SignedProducer) nextToResend(name string) (recentEntry, bool) {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	if !p.behind[name] {
		p.resending[name] = false
		return recentEntry{}, false
	}
	if rec, ok := p.recent[p.gap[name]]; ok {
		return rec, true
	}
	var oldest *recentEntry
	for s := range p.recent {
		rec := p.recent[s]
		if oldest == nil || rec.seq < oldest.seq {
			oldest = &rec
		}
	}
	if oldest == nil {
		p.resending[name] = false
		return recentEntry{}, false
	}
	return *oldest, true
}

// delivered records that the replica holds every entry up to seq. Once it holds the latest entry
// sent, it is no longer behind.
func (p *SignedProducer) delivered(name string, seq uint64) {
	p.laneMu.Lock()
	defer p.laneMu.Unlock()
	if seq+1 > p.gap[name] {
		p.gap[name] = seq + 1
	}
	if p.gap[name] > p.lastSeq {
		p.behind[name] = false
		delete(p.gap, name)
	}
}

// resend sends the entries a behind replica lacks, in order, through its lane, with a growing wait
// between failed attempts. It runs off the sender's path and ends when the replica is caught up.
func (p *SignedProducer) resend(name string) {
	var replica SignedReplica
	for _, r := range p.Replicas {
		if r.Name == name {
			replica = r
		}
	}
	backoff := p.resendMin
	for {
		rec, ok := p.nextToResend(name)
		if !ok {
			return
		}
		prev, mine, prevSeq := p.reserveLane(name, rec.seq)
		answer := make(chan asked, 1)
		p.sendOne(context.Background(), replica, rec.req, rec.hash, rec.seq, answer, prev, mine, prevSeq, true)
		a := <-answer
		if a.reply.Err == nil && p.signatureVerifies(name, a.reply) {
			p.delivered(name, rec.seq)
			backoff = p.resendMin
			continue
		}
		time.Sleep(backoff)
		if backoff *= 2; backoff > p.resendMax {
			backoff = p.resendMax
		}
	}
}

// sendOne runs in its own goroutine. Entries reach a replica in the order Append sent them:
// this call starts only after prev is done. It refuses at once when the replica already holds
// MaxWaiting entries, and gives up its wait after one timeout. A live entry is refused while
// the replica is behind; a resend (resend true) is not. Any failure marks the replica behind.
// Closing mine on every path releases this entry's place, so a dropped send never stalls the rest.
func (p *SignedProducer) sendOne(ctx context.Context, r SignedReplica, req *queuev1.AppendRequest,
	entryHash [32]byte, sequence uint64, results chan<- asked, prev, mine chan struct{}, prevSeq uint64, resend bool) {
	defer close(mine)
	defer p.settle(r.Name, sequence)
	reply := func(msg string) {
		results <- asked{name: r.Name, reply: queuestore.ReplicaReply{Key: r.Key, EntryHash: entryHash, Sequence: sequence,
			Err: errors.New(msg)}}
	}
	pend := p.pending[r.Name]
	if pend.Add(1) > MaxWaiting {
		pend.Add(-1)
		p.markBehind(r.Name, p.earliestOpen(r.Name, sequence))
		reply("behind: the replica holds its maximum of waiting entries")
		return
	}
	defer pend.Add(-1)

	if prev != nil {
		select {
		case <-prev:
		case <-time.After(p.timeout()):
			// The previous entry may still be in flight, so it may be the one the replica lacks. A
			// resend of an entry the replica already holds is confirmed again, so this is safe.
			p.markBehind(r.Name, p.earliestOpen(r.Name, prevSeq))
			reply("behind: the previous entry to this replica is still in flight")
			return
		case <-ctx.Done():
			p.markBehind(r.Name, p.earliestOpen(r.Name, prevSeq))
			reply("behind: the caller stopped while this entry waited for the replica")
			return
		}
	}
	if !resend && p.isBehind(r.Name) {
		p.markBehind(r.Name, p.earliestOpen(r.Name, sequence))
		reply("behind: an earlier entry to this replica was not stored; it is resent in order")
		return
	}
	c, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	ans := p.askOne(c, r, req, entryHash, sequence)
	if ans.Err != nil && status.Code(ans.Err) == codes.AlreadyExists {
		log.Printf("queuequorum: replica %s reports a fork at sequence %d", r.Name, sequence)
	} else if ans.Err != nil {
		p.markBehind(r.Name, p.earliestOpen(r.Name, sequence))
	}
	results <- asked{name: r.Name, reply: ans}
}

// checkSnapshot refuses to vote on a snapshot that is not the queue's current, live state: the
// record must be registered, not retired, and carry the commitment this producer was built with
// (QG61); the block time must be close to the producer's clock (QG63); and the head must not go
// back or stand still past StallLimit (QG63).
func (p *SignedProducer) checkSnapshot(snap Snapshot) error {
	if !snap.Record.Found {
		return errors.New("the queue is not registered on the finalized chain (QG61)")
	}
	if snap.Record.Retired {
		return errors.New("the queue is retired on the finalized chain (QG61)")
	}
	if snap.Record.Commitment != p.Commitment {
		return errors.New("the queue's commitment on the finalized chain is not the one this producer holds (QG61)")
	}
	if snap.Record.Version != p.Version {
		return fmt.Errorf("the queue's version on the finalized chain is %d, this producer holds %d (QG67)", snap.Record.Version, p.Version)
	}
	if skew := p.now().Sub(snap.BlockTime); skew > MaxClockSkew || skew < -MaxClockSkew {
		return fmt.Errorf("the finalized block's time is %s from the producer's clock: refusing (QG63)", skew)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	switch {
	case snap.Height < p.lastHeight:
		return fmt.Errorf("the finalized head went back from %d to %d: refusing (QG63)", p.lastHeight, snap.Height)
	case p.lastMove.IsZero() || snap.Height > p.lastHeight:
		p.lastHeight = snap.Height
		p.lastMove = now
	case now.Sub(p.lastMove) > StallLimit:
		return fmt.Errorf("the finalized head has been at %d for %s: refusing to vote on possibly stale keys (QG59)", snap.Height, now.Sub(p.lastMove))
	}
	return nil
}

func queueIDHash(owner [32]byte, queueID []byte) [32]byte {
	return tenantclient.QueueIDHash(owner, queueID)
}

// checkReplica is the per-append gate of QG27 and QG37: the certificate must verify under the
// provider's present key read at the one finalized head, and the node key must be the pinned one.
// A failure is no vote for this append.
func (p *SignedProducer) checkReplica(r SignedReplica, keys map[[32]byte][32]byte, now time.Time) error {
	present, ok := keys[r.Provider]
	if !ok {
		return errors.New("present key missing from the finalized read (QG59)")
	}
	if err := queuereplica.Verify(r.Cert, p.Genesis, r.Provider, present, now); err != nil {
		return err
	}
	pinned, ok := p.Pins.Lookup(p.Version, r.Provider)
	if !ok {
		// The pin is on disk before this key's first vote can count (QG55a).
		return p.Pins.Pin(p.Version, r.Provider, r.Key)
	}
	if pinned != r.Key {
		return errors.New("node key is not the pinned key of this provider: no vote until repair (QG37)")
	}
	return nil
}

// signatureVerifies checks a reply's signature itself, so a reply is named as acknowledged only
// when its own signature verifies (QG57). ConfirmAppend makes the vote decision.
func (p *SignedProducer) signatureVerifies(name string, reply queuestore.ReplicaReply) bool {
	for _, r := range p.Replicas {
		if r.Name != name {
			continue
		}
		if reply.Status != queuestore.StatusConfirmed {
			return false
		}
		msg := queuestore.ConfirmMessage(p.Genesis, r.Provider, reply.EntryHash, reply.Sequence, reply.Status)
		return ed25519.Verify(ed25519.PublicKey(r.Key[:]), msg, reply.Signature)
	}
	return false
}

// askOne asks one replica and turns its answer into a reply for ConfirmAppend. A failed call is a
// reply with Err set, which casts no vote.
func (p *SignedProducer) askOne(ctx context.Context, rep SignedReplica, req *queuev1.AppendRequest,
	entryHash [32]byte, sequence uint64) queuestore.ReplicaReply {
	out := queuestore.ReplicaReply{Key: rep.Key, EntryHash: entryHash, Sequence: sequence}
	resp, err := rep.Client.Append(ctx, req)
	if err != nil {
		out.Err = err
		return out
	}
	out.Status = byte(resp.GetStatus())
	out.Signature = resp.GetSignature()
	return out
}

func (p *SignedProducer) timeout() time.Duration {
	if p.Timeout <= 0 {
		return DefaultReplicaTimeout
	}
	return p.Timeout
}

func failedNames(m map[string]error) string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+": "+m[n].Error())
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func sortResult(r *SignedResult) {
	sort.Strings(r.Acked)
	sort.Strings(r.Forked)
}
