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
)

// QueuePolicy is the queue's replication and retention policy (ADR-070: R=5,
// W=3; ADR-060: 14-day retention).
type QueuePolicy struct {
	ReplicationFactor uint32
	WriteQuorum       uint32
	RetentionDays     uint32
	MaxReceives       uint32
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
	}
	return nil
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

// ParsePolicyList reads "key=value" lines for replication_factor, write_quorum,
// retention_days and max_receives. Every key is required.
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
		v, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		if err != nil {
			return p, fmt.Errorf("policy line %d: %w", n+1, err)
		}
		key = strings.TrimSpace(key)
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
	for _, k := range []string{"replication_factor", "write_quorum", "retention_days", "max_receives"} {
		if !seen[k] {
			return p, fmt.Errorf("policy is missing %s", k)
		}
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
