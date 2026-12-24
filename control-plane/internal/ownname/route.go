package ownname

import "time"

const (
	// AbsentGrace is how long a routed name stays open after its string is
	// agreed absent and no other declaration's string is present.
	AbsentGrace = time.Hour
	// UnknownLimit is how long a route stays open with no agreed answer.
	UnknownLimit = 24 * time.Hour
)

// State is what the gateway keeps on disk for one declaration on one name.
type State struct {
	Routed      bool      // the declaration is routed now
	AbsentSince time.Time // first agreed absent answer of the current absence; zero if none
	LastAgreed  time.Time // last time an answer was agreed (present or absent)
}

// Input is one check of one declaration on one name.
type Input struct {
	Now          time.Time
	Mine         Outcome // agreed outcome for this declaration's string
	OtherRouted  bool    // another declaration is routed on the name
	OtherPresent bool    // another declaration's string is agreed present
}

// Next gives the new state of a declaration on a name, following the table of
// ADR-082 Amendment 1, "Routes".
func Next(st State, in Input) State {
	switch in.Mine {
	case AgreedPresent:
		st.LastAgreed = in.Now
		st.AbsentSince = time.Time{}
		if !st.Routed {
			// Row 1 opens the route. Row 2 keeps the route of another declaration
			// that is routed and whose string is present, so this one stays closed.
			st.Routed = !(in.OtherRouted && in.OtherPresent)
		}
		return st
	case AgreedAbsent:
		st.LastAgreed = in.Now
		if !st.Routed {
			st.AbsentSince = time.Time{}
			return st
		}
		if in.OtherPresent {
			// Row 3: the routed string is absent and another valid string is present.
			st.Routed = false
			st.AbsentSince = time.Time{}
			return st
		}
		// Row 4: one hour from the first agreed absence, then closed.
		if st.AbsentSince.IsZero() {
			st.AbsentSince = in.Now
		}
		if in.Now.Sub(st.AbsentSince) >= AbsentGrace {
			st.Routed = false
			st.AbsentSince = time.Time{}
		}
		return st
	default:
		// Row 5: no agreed answer keeps the last agreed state for 24 hours at most.
		if st.Routed && in.Now.Sub(st.LastAgreed) >= UnknownLimit {
			st.Routed = false
		}
		return st
	}
}
