// Package main is the chainverify E2E helper (issue #228 Phase A,
// tests/e2e/suites/60-agent-chain-verify.sh). See main.go for the two
// subcommands; this file holds the storage-key derivation.
package main

import (
	"encoding/binary"
	"fmt"
	"os"

	"github.com/OneOfOne/xxhash"
	"golang.org/x/crypto/blake2b"
)

// twox128 is registrar.go's twox128 verbatim (control-plane/internal/
// blockchainbridge/registrar.go:713-718): two XXH64 hashes (seeds 0 and 1,
// little-endian) concatenated -- the same construction agent-chain's codec.rs
// mirrors and pins against the Go bridge's output.
func twox128(value []byte) []byte {
	result := make([]byte, 16)
	binary.LittleEndian.PutUint64(result[:8], xxhash.Checksum64S(value, 0))
	binary.LittleEndian.PutUint64(result[8:], xxhash.Checksum64S(value, 1))
	return result
}

// deployConfirmationsStorageKey is `pallet_scheduling::DeployConfirmations
// [lease_id]`'s storage key: twox128("Scheduling") ++ twox128
// ("DeployConfirmations") ++ blake2_128(lease_id LE u64) ++ lease_id LE u64
// -- codec.rs's deploy_confirmations_storage_key / map_storage_key, byte-for-
// byte the Go bridge's mapStorageKey construction (registrar.go:703-711) over
// a u64 key instead of an account. Pinned by the golden vectors in
// storage_test.go against agent-chain's cross-language test constants.
func deployConfirmationsStorageKey(leaseID uint64) []byte {
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, leaseID)
	key := append(twox128([]byte("Scheduling")), twox128([]byte("DeployConfirmations"))...)
	digest, err := blake2b.New(16, nil)
	if err != nil {
		// blake2b.New(16, nil) cannot fail for these parameters; refuse
		// loudly rather than emit a wrong key (AGENTS.md: never a silent
		// wrong path).
		fmt.Fprintf(os.Stderr, "chainverify: blake2b-128 constructor failed: %v\n", err)
		os.Exit(1)
	}
	_, _ = digest.Write(encoded)
	key = append(key, digest.Sum(nil)...)
	key = append(key, encoded...)
	return key
}

// offersStorageKey is `pallet_resource_market::Offers[provider]`'s storage
// key: twox128("ResourceMarket") ++ twox128("Offers") ++ blake2_128(account)
// ++ account -- the same Blake2_128Concat construction as
// deployConfirmationsStorageKey over a 32-byte account key. Pinned by
// storage_test.go's golden vector against the Go bridge's MapStorageKey
// construction, whose output found the compose agent's offer on the live dev
// chain (the derivation is the bridge's, verified against a real record).
func offersStorageKey(account [32]byte) []byte {
	key := append(twox128([]byte("ResourceMarket")), twox128([]byte("Offers"))...)
	digest, err := blake2b.New(16, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "chainverify: blake2b-128 constructor failed: %v\n", err)
		os.Exit(1)
	}
	_, _ = digest.Write(account[:])
	key = append(key, digest.Sum(nil)...)
	key = append(key, account[:]...)
	return key
}
