package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuepayload"
	"github.com/openinfra/network/internal/tenantkeystore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// openReceived is the consumer's check of one Receive answer (ADR-060
// Amendment 3). The node is not trusted for anything it returns. The consumer:
//
//  1. checks that the pinned producer key is the producer it asked for;
//  2. checks that the ciphertext hashes to the entry's ciphertext_hash;
//  3. rebuilds the entry core from the requested queue and producer and the
//     returned fields, and verifies the producer's composite signature with the
//     pinned key;
//  4. opens the body with its own hybrid key, and checks the salted payload_hash.
//
// Only after all four does it return the plaintext. The caller prints it and
// never acknowledges on an error.
func openReceived(resp *queuev1.ReceiveResponse, queueID []byte, producer [32]byte,
	pinnedPub []byte, sk *hybridkem.PrivateKey) ([]byte, error) {
	if err := verifyReceived(resp, queueID, producer, pinnedPub); err != nil {
		return nil, err
	}
	return queuepayload.Open(sk, queueID, producer, resp.Sequence, [32]byte(resp.PayloadHash), resp.Ciphertext)
}

// verifyReceived checks everything about an answer except that it opens: the
// body is the one the entry names, and the pinned producer signed the entry.
// An answer that fails here says nothing about the message, only about the
// replica that returned it (or about a wrong pinned key).
func verifyReceived(resp *queuev1.ReceiveResponse, queueID []byte, producer [32]byte, pinnedPub []byte) error {
	if compositesig.ShortID(pinnedPub) != producer {
		return errors.New("the pinned producer key is not the producer asked for")
	}
	if len(resp.PayloadHash) != 32 || len(resp.PrevEntryHash) != 32 || len(resp.CiphertextHash) != 32 {
		return errors.New("the answer lacks a 32-byte entry field")
	}
	if sha256.Sum256(resp.Ciphertext) != [32]byte(resp.CiphertextHash) {
		return errors.New("the body does not match the entry's ciphertext_hash")
	}
	e := queueentry.Entry{
		QueueID: queueID, ProducerKey: producer, Sequence: resp.Sequence,
		PrevEntryHash: [32]byte(resp.PrevEntryHash), Group: resp.Group,
		PayloadHash: [32]byte(resp.PayloadHash), CiphertextHash: [32]byte(resp.CiphertextHash),
		Deadline: resp.Deadline,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		return err
	}
	if err := compositesig.Verify(pinnedPub, queueProducerContext, core, resp.Signature); err != nil {
		return fmt.Errorf("the producer's signature does not verify: %w", err)
	}
	return nil
}

// readPinnedProducerKey reads the producer's composite public key, pinned by
// the consumer: hex in a file.
func readPinnedProducerKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --producer-pub-file: %w", err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		return nil, errors.New("--producer-pub-file must hold hex")
	}
	if _, err := compositesig.ParamSetOfPublicKey(b); err != nil {
		return nil, fmt.Errorf("--producer-pub-file: %w", err)
	}
	return b, nil
}

// readConsumerPrivateKey reads the consumer's hybrid private key. The file is
// normally sealed under a passphrase (queue consumer-key). A plain-hex key from
// before this change still opens; on a terminal it is sealed in place at this use,
// and otherwise it stays as it is, with a warning.
func readConsumerPrivateKey(path string) (*hybridkem.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read --consumer-private-file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("--consumer-private-file has mode %04o; it must not be readable by group or others (chmod 600)", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if tenantkeystore.IsEncrypted(raw) {
		pass, err := promptPassphrase("consumer private key passphrase: ")
		if err != nil {
			return nil, err
		}
		defer zeroBytes(pass)
		seed, err := tenantkeystore.Open(raw, pass)
		if err != nil {
			return nil, fmt.Errorf("open --consumer-private-file: %w", err)
		}
		defer zeroBytes(seed)
		return hybridkem.NewPrivateKey(seed)
	}
	seed, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		return nil, errors.New("--consumer-private-file must hold hex or a sealed keystore")
	}
	defer zeroBytes(seed)
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	sealLegacyConsumerKey(path, seed)
	return sk, nil
}

// sealLegacyConsumerKey seals a plain-hex consumer key in place when a person
// can type the passphrase. Without a terminal no prompt runs, because a prompt
// would read a script's stdin; the key stays as it is, with a warning.
func sealLegacyConsumerKey(path string, seed []byte) {
	if !stdinIsTerminal() {
		fmt.Fprintf(os.Stderr, "tenantctl: warning: %s is a plaintext consumer key; open it from a terminal once to seal it under a passphrase\n", path)
		return
	}
	fmt.Fprintf(os.Stderr, "tenantctl: %s is a plaintext consumer key; it is sealed under a passphrase now. Losing the passphrase loses this key: a consumer key has no recovery phrase.\n", path)
	if err := sealAndWrite(seed, path, true); err != nil {
		fmt.Fprintf(os.Stderr, "tenantctl: warning: %s stays plaintext: %v\n", path, err)
		return
	}
	fmt.Fprintf(os.Stderr, "tenantctl: sealed the consumer key at %s under a passphrase\n", path)
}

// writeOpened prints the plaintext only after openReceived succeeded.
func writeOpened(out io.Writer, sequence uint64, plaintext []byte) error {
	return json.NewEncoder(out).Encode(map[string]any{
		"sequence":         sequence,
		"plaintext_base64": base64.StdEncoding.EncodeToString(plaintext),
	})
}
