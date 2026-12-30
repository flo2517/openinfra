//go:build !fastchallenges

package storagechallenge

const (
	// ChallengeOneIn is pallet-storage's CHALLENGE_ONE_IN.
	ChallengeOneIn = 12
	// DayRounds is pallet-storage's DAY_ROUNDS.
	DayRounds = 288
	// ChainMarker is the storage key a chain must hold for this build to run
	// on it. A release build asks for none.
	ChainMarker = ""
)
