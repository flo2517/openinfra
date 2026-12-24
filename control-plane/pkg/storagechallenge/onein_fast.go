//go:build fastchallenges

// Test stacks only: a chain whose runtime is built with `fast-challenges`
// draws every node in every window.

package storagechallenge

const (
	ChallengeOneIn = 1
	DayRounds      = 6
	// ChainMarker is written by that runtime and by no other. This build
	// refuses a chain without it.
	ChainMarker = ":openinfra:fast-challenges"
)
