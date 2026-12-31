package tenantobjects

// The write grant of ADR-068 Amendment 2 (client side): the tenant lets its logging Agent write
// observation objects under one lease, and nothing else. The grant is public; a storage node
// accepts a write only over a connection authenticated by the Agent key the grant names (WG3).
// The node-side checks belong to the storage slices; this file is what the writer and the reader
// check before they send or trust a grant.
//
// The body is a fixed binary layout, not a protobuf message: the read grant's protobuf type has no
// write counterpart yet, and the generator for it is not on this machine. The layout is below.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/openinfra/network/internal/compositesig"
)

const (
	// WriteGrantContext is the composite signature's context for a write grant.
	WriteGrantContext = "openinfra/storage-write-grant/v1"
	// WriteGrantExpiryBlocks is how long after the lease's end a write grant lasts, in
	// finalized blocks: one hour at the 3-second slot (decision 4).
	WriteGrantExpiryBlocks = 1_200
	// WriteDiskBlock is the unit the node counts disk in (ADR-068 Amendment 2: bytes and the leaf
	// cache, in whole 4 KiB blocks, as the quota does).
	WriteDiskBlock = 4 * 1024
	// WriteMinObjectBytes is the disk each object costs at least (two blocks: the bytes and the
	// leaf cache). The day and total limits count disk, not the blob's length.
	WriteMinObjectBytes = 8 * 1024
	// MaxWriteGrantNodes is the most storage nodes a grant names: the replication factor r = 3.
	MaxWriteGrantNodes = 3

	writeBodyMagic = "OIWG"
	writeBodyVer   = 1
)

// The streams a grant may cover (a bit each in the mask).
const (
	WriteStreamStdout  uint8 = 1 << 0
	WriteStreamStderr  uint8 = 1 << 1
	WriteStreamMetrics uint8 = 1 << 2
	writeStreamsAll    uint8 = WriteStreamStdout | WriteStreamStderr | WriteStreamMetrics
)

var streamNames = map[uint8]string{
	WriteStreamStdout:  "stdout",
	WriteStreamStderr:  "stderr",
	WriteStreamMetrics: "metrics",
}

// WriteTerms are the terms a tenant grants.
type WriteTerms struct {
	Genesis [32]byte
	Lease   uint64
	// Agent is the provider account key the writes must come from (WG3).
	Agent [32]byte
	// Streams is the mask of streams the grant covers.
	Streams uint8
	// MaxDayBytes and MaxTotalBytes are the write limits, enforced by each node (decision 3).
	MaxDayBytes   uint64
	MaxTotalBytes uint64
	// ExpiryHeight is the finalized block after which the grant is void.
	ExpiryHeight uint64
	// Nodes are the storage nodes the grant names: distinct provider accounts, at most one of
	// them the lease's own provider (WG1).
	Nodes [][32]byte
}

// WriteGrant is a signed grant: the body, the key that signed it, and the signature.
type WriteGrant struct {
	Body      []byte
	PublicKey []byte
	Signature []byte
}

// ErrWriteGrant is returned for a grant that does not verify or does not match its terms.
var ErrWriteGrant = errors.New("tenantobjects: write grant refused")

// ExpiryForLeaseEnd is the expiry height of a grant for a lease that ends at leaseEnd.
func ExpiryForLeaseEnd(leaseEnd uint64) uint64 {
	return leaseEnd + WriteGrantExpiryBlocks
}

// encodeWriteBody writes the body: magic, version, genesis, lease, agent, streams, the two limits,
// the expiry, a node count, then each node (32 bytes). Integers are little-endian.
func encodeWriteBody(t WriteTerms) ([]byte, error) {
	if len(t.Nodes) > MaxWriteGrantNodes {
		return nil, fmt.Errorf("%w: %d nodes, the most is %d", ErrWriteGrant, len(t.Nodes), MaxWriteGrantNodes)
	}
	if t.Streams == 0 || t.Streams&^writeStreamsAll != 0 {
		return nil, fmt.Errorf("%w: the stream mask is empty or unknown", ErrWriteGrant)
	}
	var out bytes.Buffer
	out.WriteString(writeBodyMagic)
	out.WriteByte(writeBodyVer)
	out.Write(t.Genesis[:])
	binary.Write(&out, binary.LittleEndian, t.Lease)
	out.Write(t.Agent[:])
	out.WriteByte(t.Streams)
	binary.Write(&out, binary.LittleEndian, t.MaxDayBytes)
	binary.Write(&out, binary.LittleEndian, t.MaxTotalBytes)
	binary.Write(&out, binary.LittleEndian, t.ExpiryHeight)
	out.WriteByte(byte(len(t.Nodes)))
	for _, n := range t.Nodes {
		out.Write(n[:])
	}
	return out.Bytes(), nil
}

// WriteBodyStreams reads the streams a grant's body covers. It checks no signature: it is for the tenant's own copy.
func WriteBodyStreams(body []byte) (uint8, error) {
	terms, err := decodeWriteBody(body)
	return terms.Streams, err
}

// decodeWriteBody reads a body and refuses trailing bytes, another version or a bad stream mask.
func decodeWriteBody(body []byte) (WriteTerms, error) {
	var t WriteTerms
	r := bytes.NewReader(body)
	magic := make([]byte, len(writeBodyMagic))
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != writeBodyMagic {
		return t, fmt.Errorf("%w: not a write grant", ErrWriteGrant)
	}
	ver, err := r.ReadByte()
	if err != nil || ver != writeBodyVer {
		return t, fmt.Errorf("%w: unsupported version", ErrWriteGrant)
	}
	if _, err := io.ReadFull(r, t.Genesis[:]); err != nil {
		return t, fmt.Errorf("%w: short body", ErrWriteGrant)
	}
	if err := binary.Read(r, binary.LittleEndian, &t.Lease); err != nil {
		return t, fmt.Errorf("%w: short body", ErrWriteGrant)
	}
	if _, err := io.ReadFull(r, t.Agent[:]); err != nil {
		return t, fmt.Errorf("%w: short body", ErrWriteGrant)
	}
	if t.Streams, err = r.ReadByte(); err != nil {
		return t, fmt.Errorf("%w: short body", ErrWriteGrant)
	}
	for _, field := range []*uint64{&t.MaxDayBytes, &t.MaxTotalBytes, &t.ExpiryHeight} {
		if err := binary.Read(r, binary.LittleEndian, field); err != nil {
			return t, fmt.Errorf("%w: short body", ErrWriteGrant)
		}
	}
	count, err := r.ReadByte()
	if err != nil || int(count) > MaxWriteGrantNodes {
		return t, fmt.Errorf("%w: node count", ErrWriteGrant)
	}
	for i := 0; i < int(count); i++ {
		var n [32]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return t, fmt.Errorf("%w: short body", ErrWriteGrant)
		}
		t.Nodes = append(t.Nodes, n)
	}
	if r.Len() != 0 {
		return t, fmt.Errorf("%w: trailing bytes", ErrWriteGrant)
	}
	if t.Streams == 0 || t.Streams&^writeStreamsAll != 0 {
		return t, fmt.Errorf("%w: the stream mask is empty or unknown", ErrWriteGrant)
	}
	return t, nil
}

// SignWriteGrant signs the terms with the tenant's storage client key (ADR-050 composite).
func SignWriteGrant(key *GrantKey, t WriteTerms) (WriteGrant, error) {
	body, err := encodeWriteBody(t)
	if err != nil {
		return WriteGrant{}, err
	}
	signature, err := key.key.Sign(WriteGrantContext, body)
	if err != nil {
		return WriteGrant{}, fmt.Errorf("tenantobjects: sign the write grant: %w", err)
	}
	public := key.PublicKey()
	return WriteGrant{Body: body, PublicKey: public, Signature: signature}, nil
}

// OpenWriteGrant verifies a grant's signature under the write context with the key it carries,
// and that the key is the tenant's storage key (the grant's names live under it, WG2), then
// returns its terms. The caller compares the terms with what it expects.
func OpenWriteGrant(g WriteGrant, tenantStorageKey []byte) (WriteTerms, error) {
	if !bytes.Equal(g.PublicKey, tenantStorageKey) {
		return WriteTerms{}, fmt.Errorf("%w: signed by another key", ErrWriteGrant)
	}
	if err := compositesig.Verify(g.PublicKey, WriteGrantContext, g.Body, g.Signature); err != nil {
		return WriteTerms{}, fmt.Errorf("%w: %v", ErrWriteGrant, err)
	}
	return decodeWriteBody(g.Body)
}

// CheckWriteNodes applies WG1: distinct nodes, and at most one of them the lease's own provider.
func CheckWriteNodes(t WriteTerms, leaseProvider [32]byte) error {
	seen := map[[32]byte]bool{}
	own := 0
	for _, n := range t.Nodes {
		if seen[n] {
			return fmt.Errorf("%w: a node is named twice", ErrWriteGrant)
		}
		seen[n] = true
		if n == leaseProvider {
			own++
		}
	}
	if own > 1 {
		return fmt.Errorf("%w: %d nodes belong to the lease's provider; at most one", ErrWriteGrant, own)
	}
	return nil
}

// CheckWritePut is the client-side check of one put under the grant (decisions 2 and 3): the name
// must be under the grant's lease and an allowed stream, the write must come before the expiry, and
// the day and total totals (the caller's counts, including this blob) must stay within the limits.
func CheckWritePut(t WriteTerms, name string, blobLen uint64, finalizedHeight, dayBytes, totalBytes uint64) error {
	if finalizedHeight >= t.ExpiryHeight {
		return fmt.Errorf("%w: the grant has expired at finalized height %d", ErrWriteGrant, t.ExpiryHeight)
	}
	if !StatementName(t.Lease, name) {
		stream, err := streamOfName(t.Lease, name)
		if err != nil {
			return err
		}
		if t.Streams&stream == 0 {
			return fmt.Errorf("%w: stream %s is not in the grant", ErrWriteGrant, streamNames[stream])
		}
	} else if t.Streams == 0 {
		return fmt.Errorf("%w: a provider key statement needs a grant with at least one stream", ErrWriteGrant)
	} else if blobLen > MaxStatementBytes {
		return fmt.Errorf("%w: a provider key statement is at most %d bytes", ErrWriteGrant, MaxStatementBytes)
	}
	cost := (blobLen + WriteDiskBlock - 1) / WriteDiskBlock * WriteDiskBlock
	if cost < WriteMinObjectBytes {
		cost = WriteMinObjectBytes
	}
	if dayBytes+cost > t.MaxDayBytes {
		return fmt.Errorf("%w: the day limit is %d bytes", ErrWriteGrant, t.MaxDayBytes)
	}
	if totalBytes+cost > t.MaxTotalBytes {
		return fmt.Errorf("%w: the total limit is %d bytes", ErrWriteGrant, t.MaxTotalBytes)
	}
	return nil
}

// streamOfName returns the stream bit of an object named observation/<lease>/<stream>/...
func streamOfName(lease uint64, name string) (uint8, error) {
	prefix := fmt.Sprintf("observation/%d/", lease)
	if !strings.HasPrefix(name, prefix) {
		return 0, fmt.Errorf("%w: %q is not under lease %d", ErrWriteGrant, name, lease)
	}
	rest := name[len(prefix):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return 0, fmt.Errorf("%w: %q has no stream folder", ErrWriteGrant, name)
	}
	for bit, s := range streamNames {
		if s == rest[:slash] {
			return bit, nil
		}
	}
	return 0, fmt.Errorf("%w: %q names an unknown stream", ErrWriteGrant, rest[:slash])
}

// PutDecision is the idempotence rule (WG4, decision 2): a name that does not exist is written; the
// same bytes under an existing name succeed and are not counted again; different bytes are refused.
// It returns whether the bytes must be written.
func PutDecision(exists bool, stored, blob []byte) (write bool, err error) {
	if !exists {
		return true, nil
	}
	if bytes.Equal(stored, blob) {
		return false, nil
	}
	return false, fmt.Errorf("%w: a different blob is already under this name", ErrWriteGrant)
}

// MaxStatementBytes bounds one provider key statement object. The storage node refuses a larger one
// too (MAX_STATEMENT_BYTES in agent-storage).
const MaxStatementBytes = 8 * 1024

// StatementName reports whether name is a provider key statement leaf of the lease:
// observation/<lease>/provider-key/<20 digits>-<64 lowercase hex>.statement. The folder is not a stream: any grant
// with a stream covers it, and its bytes count against the same day and total limits as the logs do.
func StatementName(lease uint64, name string) bool {
	prefix := fmt.Sprintf("observation/%d/provider-key/", lease)
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	leaf := name[len(prefix):]
	if !strings.HasSuffix(leaf, ".statement") {
		return false
	}
	body := strings.TrimSuffix(leaf, ".statement")
	dash := strings.IndexByte(body, '-')
	if dash != 20 || len(body) != 20+1+64 {
		return false
	}
	for _, c := range body[:20] {
		if c < '0' || c > '9' {
			return false
		}
	}
	for _, c := range body[21:] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
