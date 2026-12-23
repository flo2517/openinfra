package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// writeStorageKey derives the storage client key from the secrets root
// (ADR-074 §6) into an encrypted keystore, so that recovering the root
// recovers the key the nodes know.
func writeStorageKey(rootPath, out string, stdout io.Writer) error {
	root, err := tenantsecrets.LoadRoot(rootPath)
	if err != nil {
		return err
	}
	seed, err := root.StorageClientSeed()
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	if err := sealAndWrite(seed, out, false); err != nil {
		return err
	}
	public, _ := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	fmt.Fprintf(stdout, "wrote the storage client key to %s\nnode operators list this key: %s\n", out, hex.EncodeToString(public))
	return nil
}
