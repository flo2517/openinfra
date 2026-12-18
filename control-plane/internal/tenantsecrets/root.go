package tenantsecrets

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	bip39 "github.com/cosmos/go-bip39"

	"github.com/openinfra/network/internal/hybridkem"
)

// SeedSize is the TSR seed length: an X-Wing decapsulation seed.
const SeedSize = hybridkem.PrivateKeySize // 32

// RecoveryWords is the recovery phrase length: BIP-39 encodes 32 bytes of
// entropy as 24 words (256 bits + 8 checksum bits).
const RecoveryWords = 24

// Errors returned by root handling.
var (
	// ErrRootExists is returned when a seed file is already present. A TSR
	// seed is never overwritten: losing it is losing every secret it wraps.
	ErrRootExists = errors.New("tenantsecrets: a secrets root already exists at this path (refusing to overwrite)")
	// ErrBadSeedFile is returned for a seed file of the wrong length. Like the
	// Agent's encryption.key, a present file of the wrong size is refused and
	// never regenerated.
	ErrBadSeedFile = errors.New("tenantsecrets: the secrets root file is not a 32-byte seed")
	// ErrBadPhrase is returned for a phrase that is not a valid 24-word
	// recovery phrase (wrong length, unknown word or failed checksum).
	ErrBadPhrase = errors.New("tenantsecrets: invalid recovery phrase")
)

// Root is the tenant secrets root (TSR): an X-Wing key pair from a 32-byte
// seed. It holds the private key; callers must not log or print it.
type Root struct {
	sk *hybridkem.PrivateKey
}

// GenerateRoot creates a new TSR from crypto/rand.
func GenerateRoot() (*Root, error) {
	_, sk, err := hybridkem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: generate the secrets root: %w", err)
	}
	return &Root{sk: sk}, nil
}

// RootFromSeed builds a TSR from its 32-byte seed.
func RootFromSeed(seed []byte) (*Root, error) {
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: %w", err)
	}
	return &Root{sk: sk}, nil
}

// Seed returns a copy of the 32-byte TSR seed. It is the backup secret.
func (r *Root) Seed() []byte { return r.sk.Bytes() }

// PublicKey returns the TSR's X-Wing public key (1216 bytes on the wire). It
// is never published on chain (ADR-051 §2); it is used to wrap DEKs.
func (r *Root) PublicKey() *hybridkem.PublicKey { return r.sk.PublicKey() }

// Save writes the seed file with mode 0600, creating parent directories 0700.
// It refuses to overwrite an existing file, whatever it contains.
func (r *Root) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("tenantsecrets: create the seed directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrRootExists
		}
		return fmt.Errorf("tenantsecrets: create the seed file: %w", err)
	}
	seed := r.sk.Bytes()
	_, werr := f.Write(seed)
	clear(seed)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("tenantsecrets: write the seed file: %w", werr)
	}
	return nil
}

// LoadRoot reads a seed file written by Save. A file that is not exactly
// SeedSize bytes is refused with ErrBadSeedFile, never repaired.
func LoadRoot(path string) (*Root, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: read the seed file: %w", err)
	}
	defer clear(seed)
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrBadSeedFile, len(seed))
	}
	return RootFromSeed(seed)
}

// Phrase returns the 24-word recovery phrase of the seed: the BIP-39 encoding
// (English wordlist) of the 32-byte seed. Anyone holding the phrase holds the
// root: show it once, to the tenant, and never log it.
func (r *Root) Phrase() (string, error) {
	seed := r.sk.Bytes()
	defer clear(seed)
	return encodePhrase(seed), nil
}

// RootFromPhrase recovers a TSR from its 24-word recovery phrase. A phrase of
// any other length, with an unknown word, or with a failed checksum is refused
// with ErrBadPhrase. (A 12- or 18-word phrase would encode a shorter seed and
// is refused: the TSR seed is always 32 bytes.)
func RootFromPhrase(phrase string) (*Root, error) {
	seed, err := decodePhrase(phrase)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return RootFromSeed(seed)
}

// encodePhrase is BIP-39's entropy-to-mnemonic for 256 bits of entropy:
// entropy || first 8 bits of sha256(entropy) is 264 bits, read as 24 groups of
// 11 bits, each an index into the 2048-word English list. The wordlist is the
// only thing taken from the go-bip39 module: the encoding itself is these few
// lines, pinned to the BIP-39 reference vectors by the tests.
func encodePhrase(seed []byte) string {
	sum := sha256.Sum256(seed)
	bits := make([]byte, 0, SeedSize+1)
	bits = append(bits, seed...)
	bits = append(bits, sum[0])
	words := make([]string, RecoveryWords)
	for i := range words {
		var idx int
		for b := 0; b < 11; b++ {
			pos := i*11 + b
			idx = idx<<1 | int(bits[pos/8]>>(7-pos%8)&1)
		}
		words[i] = bip39.WordList[idx]
	}
	return strings.Join(words, " ")
}

func decodePhrase(phrase string) ([]byte, error) {
	words := strings.Fields(phrase)
	if len(words) != RecoveryWords {
		return nil, fmt.Errorf("%w: expected %d words, got %d", ErrBadPhrase, RecoveryWords, len(words))
	}
	bits := make([]byte, SeedSize+1)
	for i, w := range words {
		idx, ok := bip39.ReverseWordMap[w]
		if !ok {
			return nil, fmt.Errorf("%w: word %d is not in the wordlist", ErrBadPhrase, i+1)
		}
		for b := 0; b < 11; b++ {
			pos := i*11 + b
			bits[pos/8] |= byte(idx>>(10-b)&1) << (7 - pos%8)
		}
	}
	seed := bits[:SeedSize]
	sum := sha256.Sum256(seed)
	if sum[0] != bits[SeedSize] {
		clear(bits)
		return nil, fmt.Errorf("%w: checksum mismatch", ErrBadPhrase)
	}
	return seed, nil
}
