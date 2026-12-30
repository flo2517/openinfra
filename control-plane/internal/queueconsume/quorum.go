// Package queueconsume decides what a consumer delivers from a quorum read of
// the policy's replicas (ADR-060 Amendment 5). It is pure: it reads replies and
// returns a verdict. It opens, records and acks nothing.
package queueconsume

import (
	"fmt"
	"sort"
	"strings"
)

// Reply is one replica's answer to a receive: the (sequence, entry hash) it
// returned. Err is set when the replica did not answer in time or refused.
type Reply struct {
	Replica   string
	Err       error
	Sequence  uint64
	EntryHash [32]byte
}

// Verdict is the consumer's decision for one read.
type Verdict int

const (
	// Deliver: at least a write quorum agree on the expected sequence and hash.
	Deliver Verdict = iota
	// NotDelivered: fewer than a quorum agree. Nothing is recorded and nothing
	// is lost; the entry stays on the replicas.
	NotDelivered
	// Fork: two different hashes each reach a quorum at the expected sequence.
	Fork
	// Refuse: the replies are malformed, or a quorum agrees on another sequence.
	Refuse
)

func (v Verdict) String() string {
	return [...]string{"deliver", "not-delivered", "fork", "refuse"}[v]
}

// Result is a verdict with the facts behind it.
type Result struct {
	Verdict  Verdict
	Chosen   int      // index into the replies of one agreeing reply (Deliver only)
	Agree    int      // replicas agreeing with the best hash at the expected sequence
	Total    int      // replicas asked
	Disagree []string // replicas that answered a different (sequence, hash), sorted
	Missing  []string // replicas that did not answer, sorted
	Refused  []string // each replica that returned an error, with the error it returned, sorted by replica
	Detail   string
}

type key struct {
	seq  uint64
	hash [32]byte
}

// Decide applies Amendment 5 to one read. expected is the last acknowledged
// sequence plus one. quorum is the write quorum W; total is the replica set size M.
func Decide(expected uint64, quorum, total int, replies []Reply) Result {
	r := Result{Total: total}
	if total < 1 || quorum < 1 || quorum > total {
		r.Verdict = Refuse
		r.Detail = fmt.Sprintf("write quorum %d must satisfy 1 <= W <= M with M = %d", quorum, total)
		return r
	}
	if len(replies) != total {
		r.Verdict = Refuse
		r.Detail = fmt.Sprintf("%d replies for %d replicas; the replies must be the policy's replicas", len(replies), total)
		return r
	}
	seen := map[string]bool{}
	groups := map[key][]int{}
	for i, rep := range replies {
		if seen[rep.Replica] {
			r.Verdict = Refuse
			r.Detail = fmt.Sprintf("replica %s replied twice", rep.Replica)
			return r
		}
		seen[rep.Replica] = true
		if rep.Err != nil {
			r.Missing = append(r.Missing, rep.Replica)
			r.Refused = append(r.Refused, rep.Replica+": "+rep.Err.Error())
			continue
		}
		k := key{rep.Sequence, rep.EntryHash}
		groups[k] = append(groups[k], i)
	}
	sort.Strings(r.Missing)
	sort.Strings(r.Refused)

	// A quorum on another sequence is a replay or a skip: refuse, whatever else agrees.
	for k, idx := range groups {
		if k.seq != expected && len(idx) >= quorum {
			r.Verdict = Refuse
			r.Detail = fmt.Sprintf("a quorum holds sequence %d; the expected sequence is %d: a replay or a skip, refused", k.seq, expected)
			return r
		}
	}

	// Candidates at the expected sequence, largest first.
	var cands []key
	for k := range groups {
		if k.seq == expected {
			cands = append(cands, k)
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if len(groups[cands[i]]) != len(groups[cands[j]]) {
			return len(groups[cands[i]]) > len(groups[cands[j]])
		}
		return string(cands[i].hash[:]) < string(cands[j].hash[:])
	})
	if len(cands) > 0 {
		r.Agree = len(groups[cands[0]])
	}
	var quorate []key
	for _, k := range cands {
		if len(groups[k]) >= quorum {
			quorate = append(quorate, k)
		}
	}
	if len(quorate) > 1 {
		r.Verdict = Fork
		r.Detail = fmt.Sprintf("%d different entries each reach a quorum at sequence %d; refused", len(quorate), expected)
		return r
	}
	if len(quorate) == 1 {
		k := quorate[0]
		r.Verdict = Deliver
		r.Chosen = groups[k][0]
		r.Agree = len(groups[k])
		r.Disagree = disagreeing(replies, k)
		r.Detail = fmt.Sprintf("held by %d of %d at sequence %d", r.Agree, total, expected)
		return r
	}
	if len(cands) > 0 {
		r.Disagree = disagreeing(replies, cands[0])
	}
	r.Verdict = NotDelivered
	r.Detail = fmt.Sprintf("held by %d of %d at sequence %d; a quorum of %d is needed; not delivered, not acknowledged, the entry stays on the replicas",
		r.Agree, total, expected, quorum)
	if len(r.Missing) > 0 {
		// Each replica's own reason is printed: a refusal is not a silent node.
		r.Detail += "; no answer from " + strings.Join(r.Missing, ", ") + "; replicas said: " + strings.Join(r.Refused, "; ")
	}
	return r
}

// disagreeing names the answering replicas whose (sequence, hash) is not k.
func disagreeing(replies []Reply, k key) []string {
	var out []string
	for _, rep := range replies {
		if rep.Err == nil && (rep.Sequence != k.seq || rep.EntryHash != k.hash) {
			out = append(out, rep.Replica)
		}
	}
	sort.Strings(out)
	return out
}
