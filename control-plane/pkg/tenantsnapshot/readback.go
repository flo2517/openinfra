package tenantsnapshot

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"slices"

	"github.com/openinfra/network/internal/compositesig"
)

// ErrStreamTooLarge is returned when a summary names a stream longer than the caller's maximum. It is
// refused before any chunk is fetched.
var ErrStreamTooLarge = errors.New("tenantsnapshot: the summary's stream is larger than the maximum")

// ErrNoFinalizedHead is returned when the finalized height the manifest would record is 0.
var ErrNoFinalizedHead = errors.New("tenantsnapshot: the finalized height is not known")

// ErrSummaryOrder is returned when a returned pass summary does not match the tenant's own order.
var ErrSummaryOrder = errors.New("tenantsnapshot: pass summary does not match the order")

// BuildManifest is the tenant's side of a returned pass (ADR-057 Amendment 9). Nothing is signed
// unless every check passes, in this order:
//
//  1. The summary names the order's chain, lease, snapshot, sequence and volume, its consistency is
//     the order's, and the tenant key is the order's. The finalized height is known (not 0). The stream
//     is no longer than maxStream, the caller's own bound (the volume's size, or the grant's maximum
//     bytes), so a summary cannot make the tenant read more than the caller allowed.
//  2. The chunk list is the canonical cut of the stream. The list is copied at entry, so the caller
//     and fetch cannot change what is checked or signed.
//  3. Every chunk is read back through fetch, its digest is checked, every block is decrypted with
//     its tag verified, the padding is zero, and the content root is recomputed and compared.
//  4. The stream parses as an archive, and restore would accept its entries (no setuid or setgid).
//  5. The manifest is encoded, and its encoding decodes to the same bytes. Only then it is signed.
//
// The tenant's commit salt is drawn here from crypto/rand. The caller takes the order from the store
// where the tenant kept it when it signed, verifies the return record's composite signature under the
// provider's present key on the finalized chain, opens the summary with the secrets root, and fetches
// the chunks from the storage nodes, never from the Agent. The summary and fetch are checked here, not
// trusted. The archive is held in memory while it is parsed.
//
// It returns the manifest, its encoded bytes and the signature.
func BuildManifest(order Order, key *compositesig.PrivateKey, dek [32]byte, sum SummaryV1,
	finalizedHead, maxStream uint64, fetch func(uint32) ([]byte, error)) (ManifestV1, []byte, []byte, error) {
	if err := matchOrder(order, key, sum); err != nil {
		return ManifestV1{}, nil, nil, err
	}
	if finalizedHead == 0 {
		return ManifestV1{}, nil, nil, ErrNoFinalizedHead
	}
	if sum.StreamLen > maxStream {
		return ManifestV1{}, nil, nil, ErrStreamTooLarge
	}
	sum.Chunks = slices.Clone(sum.Chunks)
	if err := sum.check(); err != nil {
		return ManifestV1{}, nil, nil, err
	}
	s := Summary{StreamLen: sum.StreamLen, ContentRoot: sum.ContentRoot, PassSalt: sum.PassSalt, Chunks: sum.Chunks}
	var stream bytes.Buffer
	if err := NewOpener(dek, sum.SnapshotID).Open(s, fetch, &stream); err != nil {
		return ManifestV1{}, nil, nil, err
	}
	entries, err := ParseArchiveV1(stream.Bytes())
	if err != nil {
		return ManifestV1{}, nil, nil, err
	}
	if err := checkRestorable(entries); err != nil {
		return ManifestV1{}, nil, nil, err
	}
	var commitSalt [32]byte
	if _, err := io.ReadFull(rand.Reader, commitSalt[:]); err != nil {
		return ManifestV1{}, nil, nil, err
	}
	m := ManifestV1{
		SnapshotID:     sum.SnapshotID,
		ChainGenesis:   sum.ChainGenesis,
		TenantKeyID:    key.ShortID(),
		TenantPub:      key.PublicKey(),
		StreamLen:      sum.StreamLen,
		ContentRoot:    sum.ContentRoot,
		PassSalt:       sum.PassSalt,
		CommitSalt:     commitSalt,
		CreatedAtBlock: finalizedHead,
		Consistency:    sum.Consistency,
		Chunks:         sum.Chunks,
	}
	man, err := m.Encode()
	if err != nil {
		return ManifestV1{}, nil, nil, err
	}
	back, err := DecodeManifestV1(man)
	if err != nil {
		return ManifestV1{}, nil, nil, err
	}
	again, err := back.Encode()
	if err != nil {
		return ManifestV1{}, nil, nil, err
	}
	if !bytes.Equal(again, man) {
		return ManifestV1{}, nil, nil, ErrManifestEncoding
	}
	sig, err := SignManifest(key, m.ChainGenesis, m.SnapshotID, man)
	if err != nil {
		return ManifestV1{}, nil, nil, err
	}
	return m, man, sig, nil
}

// matchOrder checks the summary's identity against the tenant's own order and key.
func matchOrder(order Order, key *compositesig.PrivateKey, sum SummaryV1) error {
	switch {
	case sum.ChainGenesis != order.ChainGenesis:
		return ErrSummaryOrder
	case sum.LeaseID != order.LeaseID:
		return ErrSummaryOrder
	case sum.SnapshotID != order.SnapshotID:
		return ErrSummaryOrder
	case sum.OrderSequence != order.Sequence:
		return ErrSummaryOrder
	case sum.VolumeID != order.VolumeID:
		return ErrSummaryOrder
	case sum.Consistency != order.Consistency:
		return ErrSummaryOrder
	case !bytes.Equal(order.TenantPublicKey, key.PublicKey()):
		return ErrSummaryOrder
	}
	return nil
}
