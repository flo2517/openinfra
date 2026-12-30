package main

import (
	"encoding/hex"
	"errors"
	"strings"
)

// earlierSignersEnv lists the keys this Control Plane signed its event log with
// before its present one.
const earlierSignersEnv = "OPENINFRA_EVENT_LOG_EARLIER_SIGNERS"

// parseEarlierSigners reads a comma-separated list of hex Ed25519 public keys.
// An empty value lists none. Any entry that is not a key is an error, so that a
// key is never dropped silently.
func parseEarlierSigners(raw string) ([][32]byte, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var keys [][32]byte
	for _, item := range strings.Split(raw, ",") {
		key, err := hex.DecodeString(strings.TrimSpace(item))
		if err != nil || len(key) != 32 {
			return nil, errors.New(earlierSignersEnv + ": each entry must be a 32-byte hex Ed25519 public key")
		}
		keys = append(keys, [32]byte(key))
	}
	return keys, nil
}
