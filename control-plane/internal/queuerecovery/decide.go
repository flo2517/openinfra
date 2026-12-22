// Package queuerecovery decides what a producer does with a pending send,
// given what each replica of the policy reports (ADR-060 Amendment 4). It is
// pure: it reads answers and returns a verdict. It sends and abandons nothing.
package queuerecovery

import (
	"fmt"
	"sort"
	"strings"
)

// Answer is one replica's reply to a held-entry query.
type Answer struct {
	Replica string
	// Err is set when the replica did not answer. Unreachable means undecided.
	Err error
	// Held is true when the replica holds an entry at the sequence.
	Held bool
	// Digest is the held entry's digest; meaningful only when Held.
	Digest [32]byte
	// FinalizedHeight is the height the replica reports with its answer.
	FinalizedHeight uint64
}

// Verdict is the client's decision for a pending entry.
type Verdict int

const (
	// Sent: at least a write quorum holds the pending digest. Clear the pending state.
	Sent Verdict = iota
	// Resend: the deadline has not passed everywhere. Resend the same signed bytes
	// to the replicas that answered nothing, and keep the entry pending.
	Resend
	// Fork: a replica holds a different digest at this sequence. Stop and report.
	Fork
	// UnderQuorum: the deadline has passed everywhere and fewer than a write quorum
	// hold the entry. Report "held by N of M" and refuse. Never abandon, never sent.
	UnderQuorum
	// Abandon: every replica answered nothing, and the deadline has passed at each
	// one. No node can accept the entry, so it may be dropped (keeping its bytes).
	Abandon
	// Refuse: a replica did not answer after the deadline; name it, and keep refusing.
	Refuse
)

func (v Verdict) String() string {
	return [...]string{"sent", "resend", "fork", "under-quorum", "abandon", "refuse"}[v]
}

// Decision is a verdict with the facts behind it.
type Decision struct {
	Verdict Verdict
	Held    int      // replicas holding the pending digest
	Total   int      // replicas asked
	Missing []string // replicas that did not answer, sorted
	Nothing []string // replicas that answered "nothing", sorted
	Detail  string
}

// Decide applies ADR-060 Amendment 4 to the answers for one pending entry.
// quorum is the policy's write quorum W; total is the replica set size M.
func Decide(pending [32]byte, deadline uint64, quorum, total int, answers []Answer) Decision {
	d := Decision{Total: total}
	// QR1: the answers must be exactly the M distinct replicas of the policy,
	// and W must satisfy 1 <= W <= M. Anything else is refused, never sent.
	if total < 1 || quorum < 1 || quorum > total {
		d.Verdict = Refuse
		d.Detail = fmt.Sprintf("write quorum %d must satisfy 1 <= W <= M with M = %d", quorum, total)
		return d
	}
	if len(answers) != total {
		d.Verdict = Refuse
		d.Detail = fmt.Sprintf("%d answers for %d replicas; the answers must be the policy's replicas", len(answers), total)
		return d
	}
	seen := map[string]bool{}
	for _, a := range answers {
		if seen[a.Replica] {
			d.Verdict = Refuse
			d.Detail = fmt.Sprintf("replica %s answered twice; each replica of the policy counts once", a.Replica)
			return d
		}
		seen[a.Replica] = true
	}
	passed := true
	for _, a := range answers {
		switch {
		case a.Err != nil:
			d.Missing = append(d.Missing, a.Replica)
			passed = false // without an answer the height is unknown
		case a.Held && a.Digest != pending:
			d.Verdict = Fork
			d.Detail = fmt.Sprintf("replica %s holds another entry at this sequence", a.Replica)
			return d
		case a.Held:
			d.Held++
		default:
			d.Nothing = append(d.Nothing, a.Replica)
			if a.FinalizedHeight < deadline {
				passed = false
			}
		}
	}
	sort.Strings(d.Missing)
	sort.Strings(d.Nothing)
	list := func(xs []string) string { return strings.Join(xs, ", ") }
	switch {
	case d.Held >= quorum:
		d.Verdict = Sent
		d.Detail = fmt.Sprintf("held by %d of %d", d.Held, total)
	case !anyDeadlinePassed(answers, deadline):
		// No answering replica is past the deadline: the entry can still be accepted.
		d.Verdict = Resend
		d.Detail = fmt.Sprintf("held by %d of %d; resend to %s; the deadline has not passed", d.Held, total, list(d.Nothing))
		if len(d.Missing) > 0 {
			d.Detail += fmt.Sprintf("; no answer from %s", list(d.Missing))
		}
	case len(d.Missing) > 0:
		d.Verdict = Refuse
		d.Detail = fmt.Sprintf("no answer from %s; held by %d of %d", list(d.Missing), d.Held, total)
	case !passed:
		// Some replicas are past the deadline and some are not: the rest can still accept.
		d.Verdict = Resend
		d.Detail = fmt.Sprintf("held by %d of %d; resend to %s, which is below the deadline", d.Held, total, list(d.Nothing))
	case d.Held > 0:
		d.Verdict = UnderQuorum
		d.Detail = fmt.Sprintf("held by %d of %d after the deadline; treated as not delivered", d.Held, total)
	default:
		d.Verdict = Abandon
		d.Detail = fmt.Sprintf("every replica answered nothing past the deadline (%d of %d)", len(d.Nothing), total)
	}
	return d
}

// anyDeadlinePassed reports whether some answering replica is at or past the deadline.
func anyDeadlinePassed(answers []Answer, deadline uint64) bool {
	for _, a := range answers {
		if a.Err == nil && a.FinalizedHeight >= deadline {
			return true
		}
	}
	return false
}
