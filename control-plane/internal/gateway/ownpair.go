package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/ownname"
)

// A pair is one request that carries a version 1 declaration and the version 2 declaration of
// the same lease: each part is a 32-bit big-endian length and its bytes, and nothing may follow
// the second part. The pair is served only when the own-domain pair feature is on.
const ownPairMaxBody = 8 + maxIntakeBody + maxOwnDeclarationBody

// ErrOwnPair is returned for a pair that is not exactly two bounded parts.
var ErrOwnPair = errors.New("own-domain pair is malformed")

// EncodeOwnPair frames a version 1 and a version 2 declaration as one pair.
func EncodeOwnPair(v1, v2 []byte) ([]byte, error) {
	if len(v1) > maxIntakeBody || len(v2) > maxOwnDeclarationBody {
		return nil, ErrOwnPair
	}
	b := make([]byte, 0, 8+len(v1)+len(v2))
	b = binary.BigEndian.AppendUint32(b, uint32(len(v1)))
	b = append(b, v1...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(v2)))
	b = append(b, v2...)
	return b, nil
}

// DecodeOwnPair reads a pair in its one framing. Both lengths are checked before any slice is
// taken, and anything after the second part refuses the whole pair.
func DecodeOwnPair(b []byte) (v1, v2 []byte, err error) {
	if len(b) < 4 {
		return nil, nil, ErrOwnPair
	}
	n1 := uint64(binary.BigEndian.Uint32(b[:4]))
	if n1 > maxIntakeBody || uint64(len(b)) < 4+n1+4 {
		return nil, nil, ErrOwnPair
	}
	v1 = b[4 : 4+n1]
	rest := b[4+n1:]
	n2 := uint64(binary.BigEndian.Uint32(rest[:4]))
	if n2 > maxOwnDeclarationBody || uint64(len(rest)) != 4+n2 {
		return nil, nil, ErrOwnPair
	}
	return v1, rest[4:], nil
}

// ownV1Rec is the version 1 declaration the gateway holds for one lease: the one in force, and
// the one it replaced while that one is still valid. It is kept through a restart (the state
// file), and after its expiry until the lease ends, because it is the revision floor.
type ownV1Rec struct {
	Revision   uint64 `json:"revision"`
	Digest     string `json:"digest"` // hex: the payload digest the opening names
	Expiry     uint64 `json:"expiry"`
	Account    string `json:"account"` // hex: the declaration's account, the key that signed it
	Port       uint16 `json:"port"`
	Prev       string `json:"prev,omitempty"`
	PrevExpiry uint64 `json:"prev_expiry,omitempty"`
}

// floorFor is the revision floor of the record for one signing key: a record another key left sets none.
// Only the key in force reaches the floor, so the other key is one that was replaced.
func (r ownV1Rec) floorFor(d IngressDeclaration) (uint64, string) {
	if r.Account != hex.EncodeToString(d.Account[:]) {
		return 0, ""
	}
	return r.Revision, r.Digest
}

// codeWriter records the status and the words a handler writes, so a pair can act on the status and
// answer with both.
type codeWriter struct {
	h    http.Header
	code int
	body []byte
}

func (c *codeWriter) Header() http.Header {
	if c.h == nil {
		c.h = http.Header{}
	}
	return c.h
}

func (c *codeWriter) Write(b []byte) (int, error) {
	if c.code == 0 {
		c.code = http.StatusOK
	}
	c.body = append(c.body, b...)
	return len(b), nil
}

func (c *codeWriter) WriteHeader(code int) {
	if c.code == 0 {
		c.code = code
	}
}

// servePair handles POST /v2/pair. The version 1 declaration is checked first and writes
// nothing; the version 2 declaration then goes through the same decision as a single one; the
// version 1 declaration is kept only when that decision opened the name (204).
func (in *OwnIntake) servePair(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ownPairMaxBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	v1b, v2b, err := DecodeOwnPair(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d1, err := decodeDeclaration(v1b)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// The signature is checked before any chain read or log line.
	if err := VerifyDeclaration(d1); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	d2, err := ownname.Decode(v2b)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if code := in.reads.take(d1.Account[:], in.now()); code != 0 {
		w.WriteHeader(code)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), intakeReqTimeout)
	defer cancel()
	hash, number, err := in.sharedHead(ctx)
	if err != nil || !in.advance(number) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx = WithFinalizedHead(ctx, hash)
	digest1, err := DeclarationDigest(d1)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	code, reason, withdrawal := in.checkV1(ctx, d1, d2, number)
	if code != 0 {
		in.logPairRefusal(d1.Lease, reason)
		w.WriteHeader(code)
		return
	}
	in.reads.proved(d1.Account[:], in.now())
	if withdrawal {
		// The answer names the act, so the tool can tell a withdrawal from an opening or a
		// lease that holds nothing.
		code, acted := in.withdrawV1(d1, digest1)
		w.WriteHeader(code)
		if acted {
			io.WriteString(w, "withdrawn\n")
		}
		return
	}
	// The version 1 declaration is kept inside the same locked step as the name.
	cw := &codeWriter{}
	in.serveBody(cw, r, v2b, &pairV1{d: d1, digest: digest1})
	w.WriteHeader(cw.code)
	if len(cw.body) > 0 {
		_, _ = w.Write(cw.body)
	}
}

// checkV1 checks the version 1 declaration of a pair against the finalized head and the version 2
// declaration. It returns a status (0 when the pair may go on), the reason, and whether the
// declaration is a withdrawal. Nothing is written here.
func (in *OwnIntake) checkV1(ctx context.Context, d1 IngressDeclaration, d2 ownname.Declaration, number uint64) (int, string, bool) {
	if d1.Lease != d2.Lease {
		return http.StatusBadRequest, "the two declarations name different leases", false
	}
	if d1.Port != d2.Port {
		return http.StatusBadRequest, "the two declarations name different ports", false
	}
	if len(d2.Key) < 32 || !bytes.Equal(d2.Key[:32], d1.Account[:]) {
		return http.StatusBadRequest, "the two declarations name different accounts", false
	}
	if d1.Genesis != in.cfg.OwnGenesis || d1.Gateway != in.cfg.Gateway {
		return http.StatusBadRequest, "the version 1 declaration is for another chain or gateway", false
	}
	facts, found, err := in.cfg.Leases.LeaseFacts(ctx, d1.Lease)
	if err != nil {
		return http.StatusServiceUnavailable, "the lease could not be read", false
	}
	if !found {
		return http.StatusConflict, "the lease does not exist at the finalized head", false
	}
	// The declaration's account is the Ed25519 half of its key, which VerifyDeclaration checked: it must
	// be the key in force for the lease's consumer, at the same head.
	if in.cfg.PresentKey == nil {
		return http.StatusServiceUnavailable, "the key in force cannot be read", false
	}
	present, err := in.cfg.PresentKey(ctx, facts.Consumer)
	if err != nil {
		return http.StatusServiceUnavailable, "the key in force could not be read", false
	}
	if d1.Account != present {
		return http.StatusBadRequest, "the declaration is not signed by the key in force for the lease's account", false
	}
	if in.cfg.GroupConsumer != ([32]byte{}) && facts.Consumer == in.cfg.GroupConsumer {
		return http.StatusConflict, "a lease of the group is not served by the pair", false
	}
	digest1, err := DeclarationDigest(d1)
	if err != nil {
		return http.StatusBadRequest, "the version 1 declaration does not encode", false
	}
	in.mu.Lock()
	cur, held := in.v1[d1.Lease]
	total := len(in.v1)
	mine := 0
	for _, v := range in.v1 {
		if v.Account == hex.EncodeToString(d1.Account[:]) {
			mine++
		}
	}
	in.mu.Unlock()
	if d1.Expiry <= number {
		// A withdrawal: it writes only for a lease that already holds a version 1 declaration,
		// and only above its revision floor.
		if !held {
			return http.StatusAccepted, "withdrawal of a lease with no version 1 declaration: nothing written", false
		}
		floor, floorDigest := cur.floorFor(d1)
		if d1.Revision == floor && hex.EncodeToString(digest1[:]) == floorDigest {
			// The same withdrawal again (a rerun of the tool) is settled, not refused: the
			// withdrawal is handled by withdrawV1, which answers it as withdrawn.
			return 0, "", true
		}
		if d1.Revision <= floor {
			return http.StatusConflict, "withdrawal is not above the revision floor", false
		}
		return 0, "", true
	}
	if d1.Expiry-number > MaxIngressExpiryBlocks {
		return http.StatusBadRequest, "the version 1 expiry is further ahead than one day", false
	}
	if held {
		floor, floorDigest := cur.floorFor(d1)
		if d1.Revision < floor {
			return http.StatusConflict, "version 1 revision is below the floor", false
		}
		if d1.Revision == floor && hex.EncodeToString(digest1[:]) != floorDigest {
			return http.StatusConflict, "version 1 revision is equal to the floor with another digest", false
		}
	} else {
		if total >= maxOwnDecls {
			return http.StatusTooManyRequests, "the gateway holds its maximum of leases", false
		}
		if mine >= maxOwnDeclsPerAccount {
			return http.StatusTooManyRequests, "this account holds its share of leases", false
		}
	}
	return 0, "", false
}

// pairV1 is the version 1 declaration of a pair that the pair handler checked. It is kept with the
// name, inside the same locked step as the name.
type pairV1 struct {
	d      IngressDeclaration
	digest [32]byte
}

// v1Fits checks a version 1 declaration against the floor and the limits as they are now. The
// caller holds decideMu, so nothing can change between this check and the write.
func (in *OwnIntake) v1Fits(d IngressDeclaration, digest [32]byte) (int, string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	h := hex.EncodeToString(digest[:])
	if cur, held := in.v1[d.Lease]; held {
		floor, floorDigest := cur.floorFor(d)
		if d.Revision < floor {
			return http.StatusConflict, "version 1 revision is below the floor"
		}
		if d.Revision == floor && h != floorDigest {
			return http.StatusConflict, "version 1 revision is equal to the floor with another digest"
		}
		return 0, ""
	}
	mine := 0
	acct := hex.EncodeToString(d.Account[:])
	for _, v := range in.v1 {
		if v.Account == acct {
			mine++
		}
	}
	if len(in.v1) >= maxOwnDecls {
		return http.StatusTooManyRequests, "the gateway holds its maximum of leases"
	}
	if mine >= maxOwnDeclsPerAccount {
		return http.StatusTooManyRequests, "this account holds its share of leases"
	}
	return 0, ""
}

// holdsV1InForce says whether a version 1 declaration in force, on this port, is held for the lease.
// A withdrawn or expired record is not in force.
func (in *OwnIntake) holdsV1InForce(lease, number uint64, port uint16) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	v, ok := in.v1[lease]
	return ok && v.Expiry > number && v.Port == port
}

// putV1 keeps a version 1 declaration that opened a name. A newer digest keeps the one it
// replaces until that one expires. The caller holds decideMu.
func (in *OwnIntake) putV1(d IngressDeclaration, digest [32]byte) {
	in.mu.Lock()
	defer in.mu.Unlock()
	h := hex.EncodeToString(digest[:])
	rec := ownV1Rec{Revision: d.Revision, Digest: h, Expiry: d.Expiry, Account: hex.EncodeToString(d.Account[:]), Port: d.Port}
	if cur, held := in.v1[d.Lease]; held {
		rec.Prev, rec.PrevExpiry = cur.Prev, cur.PrevExpiry
		if cur.Digest != h {
			rec.Prev, rec.PrevExpiry = cur.Digest, cur.Expiry
		}
	}
	if in.v1 == nil {
		in.v1 = map[uint64]ownV1Rec{}
	}
	in.v1[d.Lease] = rec
	in.saveLocked()
}

// withdrawV1 records a withdrawal above the floor: it closes every own name of the lease and keeps
// the withdrawn revision as the floor. It writes only for a lease that holds a version 1 declaration,
// and it checks the floor under decideMu, after the lookups.
func (in *OwnIntake) withdrawV1(d IngressDeclaration, digest [32]byte) (int, bool) {
	in.decideMu.Lock()
	defer in.decideMu.Unlock()
	in.mu.Lock()
	cur, held := in.v1[d.Lease]
	in.mu.Unlock()
	if !held {
		return http.StatusAccepted, false // nothing to withdraw: the lease holds no version 1
	}
	floor, floorDigest := cur.floorFor(d)
	if d.Revision == floor && hex.EncodeToString(digest[:]) == floorDigest {
		return http.StatusAccepted, true // the same withdrawal again is settled: withdrawn
	}
	if d.Revision <= floor {
		return http.StatusConflict, false
	}
	in.closeLeaseNamesLocked(d.Lease)
	in.mu.Lock()
	in.v1[d.Lease] = ownV1Rec{Revision: d.Revision, Digest: hex.EncodeToString(digest[:]), Expiry: d.Expiry,
		Account: hex.EncodeToString(d.Account[:]), Port: d.Port}
	in.saveLocked()
	in.mu.Unlock()
	return http.StatusAccepted, true
}

// closeLeaseNamesLocked closes the own names a lease serves, keeping the revision floor. The caller
// holds decideMu. It does not call LeaseOver: that hook ends the group's floors as well.
func (in *OwnIntake) closeLeaseNamesLocked(lease uint64) {
	in.mu.Lock()
	var gone []string
	for key, d := range in.decls {
		if d.Lease == lease {
			delete(in.decls, key)
			gone = append(gone, d.Name)
		}
	}
	in.saveLocked()
	var closeNow []string
	for _, name := range gone {
		if !in.hasEntryLocked(name) {
			closeNow = append(closeNow, name)
		}
	}
	in.mu.Unlock()
	for _, name := range closeNow {
		in.cfg.Table.CloseName(name)
	}
	in.cfg.Table.LeaseDown(lease, "the version 1 declaration of the lease was withdrawn")
}

// pairHead is a finalized head read, and when it was read.
type pairHead struct {
	hash   string
	number uint64
	at     time.Time
	ok     bool
}

// pairHeadTTL is how long a head read serves the pair route.
const pairHeadTTL = 2 * time.Second

// sharedHead returns the finalized head, reusing a read of the last pairHeadTTL. A failed read
// is not cached.
func (in *OwnIntake) sharedHead(ctx context.Context) (string, uint64, error) {
	in.mu.Lock()
	c := in.headCache
	highest := in.highest
	in.mu.Unlock()
	// A cache below the highest head already seen is never used: it would answer for a block the
	// intake has passed.
	if c.ok && time.Since(c.at) < pairHeadTTL && c.number >= highest {
		return c.hash, c.number, nil
	}
	hash, number, err := in.cfg.Head(ctx)
	if err != nil {
		return "", 0, err
	}
	in.mu.Lock()
	in.headCache = pairHead{hash: hash, number: number, at: time.Now(), ok: true}
	in.mu.Unlock()
	return hash, number, nil
}

// The refusal log is bounded: one line per lease a minute, at most pairLogMaxLeases leases tracked,
// and at most pairLogPerMinute lines in all. A signer can pick any lease number before anything
// proves it is theirs, so the map and the log cannot grow with the requests.
const (
	pairLogMaxLeases = 1024
	pairLogPerMinute = 60
)

// logPairRefusal writes a refusal line for a lease, within the bounds above.
func (in *OwnIntake) logPairRefusal(lease uint64, reason string) {
	in.logRefusal("own-domain pair", lease, reason)
}

// logRefusal writes a refusal line for a lease, within the bounds above; kind names the request.
func (in *OwnIntake) logRefusal(kind string, lease uint64, reason string) {
	in.logLine("refused", kind, lease, reason)
}

// logWait says why a declaration waits (202): the same bounded line, with its own rate key so a
// waiting customer's retries cannot hide a refusal of the same lease.
func (in *OwnIntake) logWait(kind string, lease uint64, reason string) {
	in.logLine("waiting", kind, lease, reason)
}

// logKey is what one line a minute is counted by: the verb, the lease and the reason. The verb is a
// field of its own: a signer picks any lease number, so no number may stand for another lease's
// waiting line. The reason is a field too: a line for one reason never hides a line for another
// reason of the same lease.
type logKey struct {
	verb   string
	lease  uint64
	reason string
}

func (in *OwnIntake) logLine(verb, kind string, lease uint64, reason string) {
	key := logKey{verb: verb, lease: lease, reason: reason}
	in.mu.Lock()
	if in.pairLogSeen == nil {
		in.pairLogSeen = map[logKey]time.Time{}
	}
	now := time.Now()
	if now.Sub(in.pairLogWindow) >= time.Minute {
		in.pairLogWindow = now
		in.pairLogLines = 0
	}
	if in.pairLogLines >= pairLogPerMinute {
		in.mu.Unlock()
		return
	}
	last, seen := in.pairLogSeen[key]
	if seen && now.Sub(last) < time.Minute {
		in.mu.Unlock()
		return
	}
	if !seen && len(in.pairLogSeen) >= pairLogMaxLeases {
		// Forget the leases whose minute has passed; if none has, the line is not written.
		for l, t := range in.pairLogSeen {
			if now.Sub(t) >= time.Minute {
				delete(in.pairLogSeen, l)
			}
		}
		if len(in.pairLogSeen) >= pairLogMaxLeases {
			in.mu.Unlock()
			return
		}
	}
	in.pairLogSeen[key] = now
	in.pairLogLines++
	in.mu.Unlock()
	log.Printf("gateway: %s %s for lease %d: %s", kind, verb, lease, reason)
}
