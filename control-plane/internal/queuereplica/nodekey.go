package queuereplica

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/openinfra/network/internal/queuestore"
)

// NodeKeyPath returns the path of a queue node's own key file.
func NodeKeyPath(dir string) string { return filepath.Join(dir, "replica.ed25519") }

// NodeSigner signs the confirmations of one queue node. Its key is the node's own
// Ed25519 key (ADR-084 amendment 1); the provider's identity signs only the
// certificate that names this key.
type NodeSigner struct {
	priv ed25519.PrivateKey
	pub  [32]byte
}

// LoadNodeKey loads the node's signer from its key file. It never creates a key: a
// missing key is an error, so a restart cannot quietly make a new identity (QG35).
// A key that is a link or readable by others is refused (QG29).
func LoadNodeKey(path string) (*NodeSigner, error) {
	seed, err := readNodeSeed(path)
	if err != nil {
		return nil, err
	}
	return signerFromSeed(seed), nil
}

func signerFromSeed(seed []byte) *NodeSigner {
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return &NodeSigner{priv: priv, pub: pub}
}

// PublicKey is the node's key, the replica_key a reply carries.
func (s *NodeSigner) PublicKey() [32]byte { return s.pub }

// ErrNotConfirmable is returned when the node may not confirm: the entry is not
// durable on its disk, or the node is still catching up after losing its disk
// (ADR-084 rules 6 and 7). Such a reply is unsigned and never votes.
var ErrNotConfirmable = errors.New("queuereplica: the node may not confirm this entry")

// SignConfirmation signs the confirmation of an entry. It signs only when the entry
// is durable and the node is caught up, so the signature always means a vote.
func (s *NodeSigner) SignConfirmation(genesis, provider, entryHash [32]byte, sequence uint64, durable, caught bool) (status byte, sig []byte, err error) {
	if !durable || !caught {
		return 0, nil, ErrNotConfirmable
	}
	status = queuestore.StatusConfirmed
	return status, ed25519.Sign(s.priv, queuestore.ConfirmMessage(genesis, provider, entryHash, sequence, status)), nil
}

func readNodeSeed(path string) ([]byte, error) {
	// QG29: a link, or a key readable by anyone but its owner, is refused and never
	// read or overwritten.
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("queuereplica: node key %s is a link; refusing", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("queuereplica: node key %s is readable by others (mode %v); refusing", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(string(trimNL(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("queuereplica: node key file %s is not a 32-byte seed", path)
	}
	return seed, nil
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// createNodeSeed writes the seed to a temporary file (0600), fsyncs it, and links it
// into place, which fails if the path already exists. A crash cannot leave a short
// key file.
func createNodeSeed(path string, seed []byte) error {
	dir := filepath.Dir(path)
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := path + ".tmp-" + hex.EncodeToString(suffix)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create node key: %w", err)
	}
	defer os.Remove(tmp)
	if _, err := f.WriteString(hex.EncodeToString(seed) + "\n"); err != nil {
		f.Close()
		return fmt.Errorf("write node key: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("fsync node key: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil // another creator won; the caller reads theirs
		}
		return fmt.Errorf("place node key: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ErrKeyExists is returned by InitNodeKey when the node already has a key. A lost
// key is not restored by init: the provider issues a new certificate for a new key.
var ErrKeyExists = errors.New("queuereplica: the node already has a key; a lost key needs a new certificate")

// InitNodeKey is the one-time init of a node's key (QG31): it creates the key and
// refuses when one exists, so a restart never quietly makes a new identity.
func InitNodeKey(path string) (*NodeSigner, error) {
	if _, err := os.Lstat(path); err == nil {
		return nil, ErrKeyExists
	}
	fresh := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}
	if err := createNodeSeed(path, fresh); err != nil {
		return nil, err
	}
	return LoadNodeKey(path)
}

// SignRepairAnswer signs a repair answer (ADR-084 Amendment 2) with the node key. The
// caller builds the message with queuestore.RepairAnswerMessage, so the bytes are checked
// in one place.
func (s *NodeSigner) SignRepairAnswer(msg []byte) []byte {
	return ed25519.Sign(s.priv, msg)
}

// PrivateKey returns the node key for signing repair requests (the caller key of ADR-084
// Amendment 2). It never leaves the process.
func (s *NodeSigner) PrivateKey() ed25519.PrivateKey { return s.priv }

// SignSettled signs a settled-state answer (ADR-084 Amendment 3) with the node key. The caller builds the
// message with queuestore.SettledMessage.
func (s *NodeSigner) SignSettled(msg []byte) []byte {
	return ed25519.Sign(s.priv, msg)
}
