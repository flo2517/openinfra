package tenantclient

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2b"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/openinfra/network/internal/compositesig"
)

// Queue policy and replica set (ADR-073 Amendment 1, Proposed). They feed the
// commitment, so their encodings are fixed here and checked by shared vectors.
const (
	QueuePolicyDomain     = "openinfra/queue-policy/v1"
	QueueReplicaSetDomain = "openinfra/queue-replica-set/v1"
)

// Field numbers of the canonical QueuePolicy encoding. They are fixed by the
// amendment; a new field needs a new number and a vector.
const (
	policyFieldReplicationFactor protowire.Number = 1
	policyFieldWriteQuorum       protowire.Number = 2
	policyFieldRetentionDays     protowire.Number = 3
	policyFieldMaxReceives       protowire.Number = 4
	policyFieldOwner             protowire.Number = 5
	policyFieldProducer          protowire.Number = 6
	policyFieldConsumer          protowire.Number = 7
	policyFieldMaxBytes          protowire.Number = 8
)

// QueuePolicy is the queue's replication and retention policy (ADR-070: R=5,
// W=3; ADR-060: 14-day retention).
type QueuePolicy struct {
	ReplicationFactor uint32
	WriteQuorum       uint32
	RetentionDays     uint32
	MaxReceives       uint32
	// Owner is the account that registered the queue (ADR-073 Policy amendment).
	Owner [32]byte
	// Producers are composite public keys (ADR-050). A producer's account is
	// its short id, blake2b-256 of the key.
	Producers [][]byte
	// Consumers are accounts that may receive and ack.
	Consumers [][32]byte
	// MaxBytes is the most the queue may hold on each replica, in bytes of stored entries. The owner states it
	// in the signed policy, so it is committed on chain with the rest. A replica admits the queue only if it
	// has room for it (the node's own settings), and it stays stated: there is no default size.
	MaxBytes uint64
}

// MaxPolicyListLen bounds the producer and consumer lists.
const MaxPolicyListLen = 64

// MaxRetentionDays is the longest retention a queue may state (ADR-060 Q3: 14 days, the default and the maximum).
const MaxRetentionDays = 14

// QueueEntryStoredMaxBytes is the largest entry as the store keeps it: the body (256 KiB) with its header and
// signatures.
const QueueEntryStoredMaxBytes = 256<<10 + 16<<10

// MinMaxBytes is the least size a queue may state: two entries more than its producers, so each producer keeps
// its newest segment and there is still room for two entries.
func (p QueuePolicy) MinMaxBytes() uint64 {
	n := uint64(len(p.Producers))
	if n < 1 {
		n = 1
	}
	return (n + 2) * QueueEntryStoredMaxBytes
}

// Validate refuses a policy the queue could not honour: quorum above the
// replication factor, or a zero count.
func (p QueuePolicy) Validate() error {
	switch {
	case p.ReplicationFactor == 0:
		return errors.New("replication factor must be at least 1")
	case p.WriteQuorum == 0 || p.WriteQuorum > p.ReplicationFactor:
		return errors.New("write quorum must be between 1 and the replication factor")
	case p.RetentionDays == 0:
		return errors.New("retention must be at least 1 day")
	case p.MaxReceives == 0:
		return errors.New("max receives must be at least 1")
	case p.MaxBytes == 0:
		return errors.New("max bytes must be set: the owner states how much the queue may hold on each replica")
	case p.MaxBytes < p.MinMaxBytes():
		return fmt.Errorf("max bytes must hold two entries more than the producers it lists, each of the largest size as stored (at least %d bytes): a queue that smaller could fill and never free space", p.MinMaxBytes())
	case p.Owner == ([32]byte{}):
		return errors.New("owner must be set")
	case len(p.Producers) == 0 || len(p.Producers) > MaxPolicyListLen:
		return fmt.Errorf("producers must be 1..%d", MaxPolicyListLen)
	case len(p.Consumers) == 0 || len(p.Consumers) > MaxPolicyListLen:
		return fmt.Errorf("consumers must be 1..%d", MaxPolicyListLen)
	}
	for _, pub := range p.Producers {
		if _, err := compositesig.ParamSetOfPublicKey(pub); err != nil {
			return fmt.Errorf("producer key: %w", err)
		}
	}
	if err := noDuplicates(p.Producers); err != nil {
		return fmt.Errorf("producers: %w", err)
	}
	consumers := make([][]byte, len(p.Consumers))
	for i := range p.Consumers {
		if p.Consumers[i] == ([32]byte{}) {
			return errors.New("consumer account must not be zero")
		}
		consumers[i] = p.Consumers[i][:]
	}
	if err := noDuplicates(consumers); err != nil {
		return fmt.Errorf("consumers: %w", err)
	}
	return nil
}

// noDuplicates refuses a repeated entry. The order is not checked here; the
// encoder sorts.
func noDuplicates(items [][]byte) error {
	sorted := make([][]byte, len(items))
	copy(sorted, items)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	for i := 1; i < len(sorted); i++ {
		if bytes.Equal(sorted[i], sorted[i-1]) {
			return errors.New("duplicate entry")
		}
	}
	return nil
}

// sortedCopy returns the items in ascending byte order, without changing the input.
func sortedCopy(items [][]byte) [][]byte {
	out := make([][]byte, len(items))
	copy(out, items)
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// CanonicalPolicy returns the protobuf wire encoding of p: fields in ascending
// number order, each as a varint, with zero values omitted (proto3 defaults).
// Two implementations that follow this rule produce the same bytes.
func CanonicalPolicy(p QueuePolicy) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	var out []byte
	for _, f := range []struct {
		num protowire.Number
		val uint32
	}{
		{policyFieldReplicationFactor, p.ReplicationFactor},
		{policyFieldWriteQuorum, p.WriteQuorum},
		{policyFieldRetentionDays, p.RetentionDays},
		{policyFieldMaxReceives, p.MaxReceives},
	} {
		if f.val == 0 {
			continue
		}
		out = protowire.AppendTag(out, f.num, protowire.VarintType)
		out = protowire.AppendVarint(out, uint64(f.val))
	}
	out = protowire.AppendTag(out, policyFieldMaxBytes, protowire.VarintType)
	out = protowire.AppendVarint(out, p.MaxBytes)
	out = protowire.AppendTag(out, policyFieldOwner, protowire.BytesType)
	out = protowire.AppendBytes(out, p.Owner[:])
	for _, pub := range sortedCopy(p.Producers) {
		out = protowire.AppendTag(out, policyFieldProducer, protowire.BytesType)
		out = protowire.AppendBytes(out, pub)
	}
	consumers := make([][]byte, len(p.Consumers))
	for i := range p.Consumers {
		consumers[i] = p.Consumers[i][:]
	}
	for _, c := range sortedCopy(consumers) {
		out = protowire.AppendTag(out, policyFieldConsumer, protowire.BytesType)
		out = protowire.AppendBytes(out, c)
	}
	return out, nil
}

// PolicyHash is policy_hash = blake2b-256("openinfra/queue-policy/v1" ||
// len(canonical) || canonical), with len as u32 little-endian.
func PolicyHash(p QueuePolicy) ([32]byte, error) {
	canonical, err := CanonicalPolicy(p)
	if err != nil {
		return [32]byte{}, err
	}
	buf := []byte(QueuePolicyDomain)
	buf = appendLenPrefixed(buf, canonical)
	return blake2b.Sum256(buf), nil
}

// ReplicaSetCommitment is blake2b-256("openinfra/queue-replica-set/v1" ||
// u32le(count) || id_1 || ... || id_n), with the ids sorted ascending by
// provider id. A duplicate or an empty list is refused, so one set has one
// encoding.
func ReplicaSetCommitment(providers [][32]byte) ([32]byte, error) {
	if len(providers) == 0 {
		return [32]byte{}, errors.New("replica set must name at least one provider")
	}
	sorted := make([][32]byte, len(providers))
	copy(sorted, providers)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i][:], sorted[j][:]) < 0 })
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return [32]byte{}, fmt.Errorf("replica set lists provider %x twice", sorted[i])
		}
	}
	buf := []byte(QueueReplicaSetDomain)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(sorted)))
	for _, id := range sorted {
		buf = append(buf, id[:]...)
	}
	return blake2b.Sum256(buf), nil
}

// ParseReplicaList reads one hex provider id (32 bytes) per line. Blank lines
// and lines starting with # are skipped.
func ParseReplicaList(text string) ([][32]byte, error) {
	var out [][32]byte
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, err := decodeHex32Strict(line)
		if err != nil {
			return nil, fmt.Errorf("replica list line %d: %w", n+1, err)
		}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, errors.New("replica list is empty")
	}
	return out, nil
}

// ParsePolicyList reads "key=value" lines. The scalar keys (replication_factor,
// write_quorum, retention_days, max_receives) and owner appear once. producer
// (a hex composite public key) and consumer (a hex account) may repeat. Every
// scalar and owner is required, and Validate checks the rest.
func ParsePolicyList(text string) (QueuePolicy, error) {
	var p QueuePolicy
	seen := map[string]bool{}
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return p, fmt.Errorf("policy line %d: want key=value", n+1)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "producer":
			pub, err := hex.DecodeString(value)
			if err != nil {
				return p, fmt.Errorf("policy line %d: producer must be hex", n+1)
			}
			p.Producers = append(p.Producers, pub)
			continue
		case "consumer":
			id, err := decodeHex32Strict(value)
			if err != nil {
				return p, fmt.Errorf("policy line %d: consumer %w", n+1, err)
			}
			p.Consumers = append(p.Consumers, id)
			continue
		case "max_bytes":
			v, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return p, fmt.Errorf("policy line %d: %w", n+1, err)
			}
			if seen[key] {
				return p, fmt.Errorf("policy key %s given twice", key)
			}
			seen[key] = true
			p.MaxBytes = v
			continue
		case "owner":
			id, err := decodeHex32Strict(value)
			if err != nil {
				return p, fmt.Errorf("policy line %d: owner %w", n+1, err)
			}
			if seen[key] {
				return p, fmt.Errorf("policy key %s given twice", key)
			}
			seen[key] = true
			p.Owner = id
			continue
		}
		v, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return p, fmt.Errorf("policy line %d: %w", n+1, err)
		}
		if seen[key] {
			return p, fmt.Errorf("policy key %s given twice", key)
		}
		seen[key] = true
		switch key {
		case "replication_factor":
			p.ReplicationFactor = uint32(v)
		case "write_quorum":
			p.WriteQuorum = uint32(v)
		case "retention_days":
			p.RetentionDays = uint32(v)
		case "max_receives":
			p.MaxReceives = uint32(v)
		default:
			return p, fmt.Errorf("policy line %d: unknown key %q", n+1, key)
		}
	}
	for _, k := range []string{"replication_factor", "write_quorum", "retention_days", "max_receives", "owner"} {
		if !seen[k] {
			return p, fmt.Errorf("policy is missing %s", k)
		}
	}
	// Only a new policy is refused here. Validate leaves a longer one alone, because bundles signed before this rule
	// are on chain: their nodes keep 14 days.
	if p.RetentionDays > MaxRetentionDays {
		return p, fmt.Errorf("retention_days must be at most %d", MaxRetentionDays)
	}
	return p, p.Validate()
}

func decodeHex32Strict(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, errors.New("want 32 bytes of hex")
	}
	copy(out[:], b)
	return out, nil
}
