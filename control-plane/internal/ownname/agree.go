package ownname

// Reply is one resolver's answer for the gateway's own record name.
// Answered is false for a timeout, refusal or other silence: a silent resolver is
// not a vote for the record or against it (ADR-082 Amendment 1).
type Reply struct {
	Answered bool
	Servfail bool // a validating resolver says SERVFAIL for a bad signature
	AD       bool // the authenticated-data flag, from a validating resolver
	CNAME    bool // the record name is a CNAME here: it counts as absent (DN14)
	Records  [][]string
}

// Resolvers is the number of resolvers the gateway asks: exactly three (ADR-082 Amendment 1).
const Resolvers = 3

// Outcome is what the gateway agrees on for one declaration.
type Outcome int

const (
	// Unknown: fewer than two resolvers agree, or a check was put off by a limit.
	Unknown Outcome = iota
	// AgreedPresent: at least two resolvers give a set holding the declaration's string.
	AgreedPresent
	// AgreedAbsent: at least two resolvers give a set without it, or name no record.
	AgreedAbsent
)

// Agree applies the two-of-three rule to exactly three replies for one declaration's hash.
// Silent resolvers and SERVFAIL answers are not counted.
func Agree(replies [Resolvers]Reply, want [32]byte) Outcome {
	present, absent := 0, 0
	for _, r := range replies {
		// DN52: AD is not needed for a vote, or only signed domains could be used. The start check
		// proves each resolver validates; a vote is an answer that is not SERVFAIL.
		if !r.Answered || r.Servfail {
			continue
		}
		if !r.CNAME && HasRecord(r.Records, want) {
			present++
		} else {
			absent++
		}
	}
	switch {
	case present >= 2:
		return AgreedPresent
	case absent >= 2:
		return AgreedAbsent
	default:
		return Unknown
	}
}

// ResolverUsable is the start check of one resolver (ADR-082 Amendment 1):
// a name signed badly on purpose must fail, and a correctly signed name must come
// back with the authenticated-data flag set. A resolver that fails is not used.
func ResolverUsable(badlySigned, wellSigned Reply) bool {
	if !badlySigned.Answered || !badlySigned.Servfail {
		return false
	}
	return wellSigned.Answered && !wellSigned.Servfail && wellSigned.AD
}
