package queueregistry

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// SetupContext is the composite signature context of an owner's setup bundle.
const SetupContext = "openinfra-queue-setup-v1"

// Bundle is what the owner hands the node at setup (ADR-073 policy amendment):
// the queue, the chain's version it applies to, the policy, the replica set,
// and the owner's composite signature over all of them.
type Bundle struct {
	// QueueID is derived from the owner and Nonce (tenantclient.QueueIDFromNonce);
	// Verify refuses a bundle whose id is not.
	QueueID    []byte
	Nonce      [32]byte
	Version    uint32
	OwnerKey   []byte // the composite public key that signed the file: the owner account's key in force when it was signed
	Policy     tenantclient.QueuePolicy
	ReplicaSet [32]byte
	// Replicas is the replica list the commitment was made from. It is not
	// signed itself: Verify checks that it recomputes ReplicaSet, and the chain
	// check covers the commitment. Recovery reads its replicas from here.
	Replicas  [][32]byte
	Signature []byte
}

// bundleCore is the signed preimage: u32le-prefixed queue id, u32le version,
// u32le-prefixed canonical policy, replica set commitment, nonce.
func bundleCore(queueID []byte, version uint32, policy tenantclient.QueuePolicy, replicaSet, nonce [32]byte) ([]byte, error) {
	canon, err := tenantclient.CanonicalPolicy(policy)
	if err != nil {
		return nil, err
	}
	var out []byte
	out = appendU32LenPrefixed(out, queueID)
	out = binary.LittleEndian.AppendUint32(out, version)
	out = appendU32LenPrefixed(out, canon)
	out = append(out, replicaSet[:]...)
	return append(out, nonce[:]...), nil
}

func appendU32LenPrefixed(dst, v []byte) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(v)))
	return append(dst, v...)
}

// NewBundle signs a setup bundle with the key in force of the policy's owner, which the caller reads at a finalized
// head and names. The queue id is derived from the owner, which stays the same when its key changes, and the nonce.
func NewBundle(signer *compositesig.PrivateKey, keyInForce, nonce [32]byte, version uint32,
	policy tenantclient.QueuePolicy, replicaSet [32]byte) (*Bundle, error) {
	pub := signer.PublicKey()
	if !bytes.Equal(pub[:32], keyInForce[:]) {
		return nil, errors.New("the wallet's key is not the key in force of the policy's owner")
	}
	id := tenantclient.QueueIDFromNonce(policy.Owner, nonce)
	queueID := id[:]
	core, err := bundleCore(queueID, version, policy, replicaSet, nonce)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(SetupContext, core)
	if err != nil {
		return nil, err
	}
	return &Bundle{QueueID: append([]byte(nil), queueID...), Nonce: nonce, Version: version, OwnerKey: pub,
		Policy: policy, ReplicaSet: replicaSet, Signature: sig}, nil
}

// Verify checks the bundle against the account's key in force, which the caller reads at a finalized head and
// names: a bundle signed by any other key is refused. A version the chain does not hold yet is checked this way,
// before it is recorded. There is no default key: a caller that has no key in force cannot verify.
func (b *Bundle) Verify(keyInForce [32]byte) error {
	if len(b.OwnerKey) < 32 || !bytes.Equal(b.OwnerKey[:32], keyInForce[:]) {
		return errors.New("the bundle is not signed by the account's key in force")
	}
	return b.verifyFile()
}

// VerifyRecorded checks a bundle whose commitment and version the chain holds. Only the account's key in force
// could have recorded them, so the chain's digest is the proof of the policy. The signature must still verify
// under the key the file names, which may have been replaced since the version was recorded (ADR-045 Amendment
// 12). The commitment is recomputed here, so no caller passes a digest the file does not carry.
func (b *Bundle) VerifyRecorded(commitment [32]byte, version uint32) error {
	if b.Version != version {
		return errors.New("the bundle's version is not the chain's")
	}
	ph, err := tenantclient.PolicyHash(b.Policy)
	if err != nil {
		return err
	}
	if tenantclient.QueueCommitment(b.QueueID, b.Policy.Owner, b.ReplicaSet, ph) != commitment {
		return errors.New("the bundle does not match the chain's commitment")
	}
	return b.verifyFile()
}

// verifyFile checks what every bundle must satisfy under the key that signed it: the replica list against its
// commitment, the queue id against the owner and nonce, and the signature over the signed core.
func (b *Bundle) verifyFile() error {
	if len(b.OwnerKey) < 32 {
		return errors.New("the bundle carries no signing key")
	}
	if len(b.Replicas) > 0 {
		c, err := tenantclient.ReplicaSetCommitment(b.Replicas)
		if err != nil || c != b.ReplicaSet {
			return errors.New("the bundle's replica list does not match its replica set commitment")
		}
	}
	want := tenantclient.QueueIDFromNonce(b.Policy.Owner, b.Nonce)
	if !bytes.Equal(b.QueueID, want[:]) {
		return errors.New("the bundle's queue id is not derived from its owner and nonce")
	}
	core, err := bundleCore(b.QueueID, b.Version, b.Policy, b.ReplicaSet, b.Nonce)
	if err != nil {
		return err
	}
	return compositesig.Verify(b.OwnerKey, SetupContext, core, b.Signature)
}

type bundleJSON struct {
	QueueID     string   `json:"queue_id"`
	Version     uint32   `json:"version"`
	OwnerKey    string   `json:"owner_key"`
	Owner       string   `json:"owner"`
	Replication uint32   `json:"replication_factor"`
	Quorum      uint32   `json:"write_quorum"`
	Retention   uint32   `json:"retention_days"`
	MaxReceives uint32   `json:"max_receives"`
	MaxBytes    uint64   `json:"max_bytes"`
	Producers   []string `json:"producers"`
	Consumers   []string `json:"consumers"`
	ReplicaSet  string   `json:"replica_set_commitment"`
	Replicas    []string `json:"replicas,omitempty"`
	Nonce       string   `json:"nonce"`
	Signature   string   `json:"signature"`
}

// MarshalBundle encodes a bundle as JSON with hex fields.
func MarshalBundle(b *Bundle) ([]byte, error) {
	j := bundleJSON{
		QueueID: hex.EncodeToString(b.QueueID), Version: b.Version,
		OwnerKey: hex.EncodeToString(b.OwnerKey), Owner: hex.EncodeToString(b.Policy.Owner[:]),
		Replication: b.Policy.ReplicationFactor, Quorum: b.Policy.WriteQuorum,
		Retention: b.Policy.RetentionDays, MaxReceives: b.Policy.MaxReceives, MaxBytes: b.Policy.MaxBytes,
		ReplicaSet: hex.EncodeToString(b.ReplicaSet[:]), Nonce: hex.EncodeToString(b.Nonce[:]),
		Signature: hex.EncodeToString(b.Signature),
	}
	for _, r := range b.Replicas {
		j.Replicas = append(j.Replicas, hex.EncodeToString(r[:]))
	}
	for _, p := range b.Policy.Producers {
		j.Producers = append(j.Producers, hex.EncodeToString(p))
	}
	for _, c := range b.Policy.Consumers {
		j.Consumers = append(j.Consumers, hex.EncodeToString(c[:]))
	}
	return json.MarshalIndent(j, "", "  ")
}

// ParseBundle decodes a bundle file. It does not verify the signature; call Verify.
func ParseBundle(raw []byte) (*Bundle, error) {
	var j bundleJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("parse the bundle: %w", err)
	}
	b := &Bundle{Version: j.Version, Policy: tenantclient.QueuePolicy{
		ReplicationFactor: j.Replication, WriteQuorum: j.Quorum, RetentionDays: j.Retention, MaxReceives: j.MaxReceives,
		MaxBytes: j.MaxBytes,
	}}
	var err error
	if b.QueueID, err = hex.DecodeString(j.QueueID); err != nil || len(b.QueueID) == 0 {
		return nil, errors.New("bundle: queue_id must be hex")
	}
	if b.OwnerKey, err = hex.DecodeString(j.OwnerKey); err != nil {
		return nil, errors.New("bundle: owner_key must be hex")
	}
	if b.Signature, err = hex.DecodeString(j.Signature); err != nil {
		return nil, errors.New("bundle: signature must be hex")
	}
	if err := decodeHex32Field(j.Owner, &b.Policy.Owner); err != nil {
		return nil, fmt.Errorf("bundle: owner: %w", err)
	}
	if err := decodeHex32Field(j.ReplicaSet, &b.ReplicaSet); err != nil {
		return nil, fmt.Errorf("bundle: replica_set_commitment: %w", err)
	}
	if err := decodeHex32Field(j.Nonce, &b.Nonce); err != nil {
		return nil, fmt.Errorf("bundle: nonce: %w", err)
	}
	for _, r := range j.Replicas {
		var id [32]byte
		if err := decodeHex32Field(r, &id); err != nil {
			return nil, fmt.Errorf("bundle: replicas: %w", err)
		}
		b.Replicas = append(b.Replicas, id)
	}
	for _, p := range j.Producers {
		k, err := hex.DecodeString(p)
		if err != nil {
			return nil, errors.New("bundle: producers must be hex")
		}
		b.Policy.Producers = append(b.Policy.Producers, k)
	}
	for _, c := range j.Consumers {
		var a [32]byte
		if err := decodeHex32Field(c, &a); err != nil {
			return nil, fmt.Errorf("bundle: consumer: %w", err)
		}
		b.Policy.Consumers = append(b.Policy.Consumers, a)
	}
	return b, nil
}

func decodeHex32Field(s string, dst *[32]byte) error {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return errors.New("want 32 bytes of hex")
	}
	copy(dst[:], raw)
	return nil
}

// Store holds the admissions the node has installed, one per queue.
type Store struct {
	mu      sync.Mutex
	byQueue map[string]*Admitted
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{byQueue: map[string]*Admitted{}} }

// Admitted returns the installed admission for a queue.
func (s *Store) Admitted(queueID []byte) (*Admitted, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byQueue[string(queueID)]
	return a, ok
}

// Install admits a bundle against the chain's record, verifies its signature for that record, and keeps it.
// Installing the same bundle again changes nothing. A bundle whose version is
// not the chain's, or older than one already installed, is refused.
func (s *Store) Install(chain Chain, b *Bundle) (*Admitted, error) {
	a, err := Admit(chain, b.QueueID, b.Policy, b.ReplicaSet)
	if err != nil {
		return nil, err
	}
	if a.Version != b.Version {
		return nil, ErrPolicyVersion
	}
	// The chain holds this commitment and version: the file's own key signs it, which may have been replaced
	// since the version was recorded.
	if err := b.VerifyRecorded(a.Commitment, a.Version); err != nil {
		return nil, fmt.Errorf("bundle signature: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.byQueue[string(b.QueueID)]; ok {
		// Queue ids are only unique per owner. Until admissions are keyed by
		// (owner, queue id), one node serves one owner per raw id, so a second
		// owner's bundle must not replace the first one's files and policy.
		if cur.Policy.Owner != a.Policy.Owner {
			return nil, ErrOtherOwner
		}
		switch {
		case cur.Version > a.Version:
			return nil, ErrOlderPolicy
		case cur.Version == a.Version && subtle.ConstantTimeCompare(cur.Commitment[:], a.Commitment[:]) == 1:
			return cur, nil
		case cur.Version == a.Version:
			return nil, ErrCommitment
		}
	}
	s.byQueue[string(b.QueueID)] = a
	return a, nil
}
