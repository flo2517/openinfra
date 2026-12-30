package ownname

import "time"

const (
	// AbsentGrace is how long a routed name stays open after its string is
	// agreed absent and no other declaration's string is present.
	AbsentGrace = time.Hour
	// UnknownLimit is how long a route stays open after the last agreed answer.
	UnknownLimit = 24 * time.Hour
)

// Decl is one declaration on a name and the outcome agreed for it this round.
// The slice order is the order in which the gateway recorded the declarations.
//
// ID is the record hash h of the declaration, never its revision or digest. The
// customer's tool renews a declaration each day with the same h, so a renewal does
// not change the ID and does not cut the route.
type Decl struct {
	ID      string
	Outcome Outcome
}

// NameState is what the gateway keeps on disk for one name. At most one declaration
// is routed on a name at any time (ADR-082 Amendment 1, DN12).
type NameState struct {
	Routed      string    // the routed declaration's ID; empty when the name is closed
	AbsentSince time.Time // first agreed absence of the routed string; zero if none
	LastAgreed  time.Time // last time an answer was agreed for the routed string
}

// DecideName gives the next state of one name from the agreed outcome of every
// declaration on it. It is the one place a route is opened or closed, so two
// declarations cannot be routed together.
func DecideName(st NameState, now time.Time, decls []Decl) NameState {
	// A time after now (the clock was set back) closes the route: the safe side.
	// It then goes on, so a declaration whose string is present opens in this same round.
	if st.LastAgreed.After(now) || st.AbsentSince.After(now) {
		st = NameState{}
	}
	outcome := func(id string) Outcome {
		for _, d := range decls {
			if d.ID == id {
				return d.Outcome
			}
		}
		return Unknown
	}
	declared := func(id string) bool {
		for _, d := range decls {
			if d.ID == id {
				return true
			}
		}
		return false
	}
	firstPresent := func(except string) string {
		for _, d := range decls {
			if d.ID != except && d.Outcome == AgreedPresent {
				return d.ID
			}
		}
		return ""
	}

	if st.Routed != "" && !declared(st.Routed) {
		// DN16: the routed declaration ended or was withdrawn. Its route closes at once,
		// and another declaration whose string is present may open in this same round.
		st.Routed, st.AbsentSince = "", time.Time{}
	}

	if st.Routed != "" {
		switch outcome(st.Routed) {
		case AgreedPresent:
			st.LastAgreed = now
			st.AbsentSince = time.Time{}
		case AgreedAbsent:
			st.LastAgreed = now
			if firstPresent(st.Routed) != "" {
				// Holder change: the routed string is agreed absent, another is agreed present.
				st.Routed, st.AbsentSince = "", time.Time{}
			} else {
				if st.AbsentSince.IsZero() {
					st.AbsentSince = now
				}
				if now.Sub(st.AbsentSince) >= AbsentGrace {
					st.Routed, st.AbsentSince = "", time.Time{}
				}
			}
		default: // Unknown
			if !st.AbsentSince.IsZero() && now.Sub(st.AbsentSince) >= AbsentGrace {
				st.Routed, st.AbsentSince = "", time.Time{} // DN13: the hour counts from the absence
			} else if now.Sub(st.LastAgreed) >= UnknownLimit {
				st.Routed, st.AbsentSince = "", time.Time{}
			}
		}
	}

	if st.Routed == "" {
		// Nobody routed: open the one recorded first among those agreed present.
		if id := firstPresent(""); id != "" {
			st.Routed = id
			st.LastAgreed = now
			st.AbsentSince = time.Time{}
		}
	}
	return st
}
