package tenantsnapshot

import (
	"bytes"
	"errors"
	"io"

	"github.com/openinfra/network/internal/compositesig"
)

// ErrSummaryOrder is returned when a returned pass summary does not match the tenant's own order.
var ErrSummaryOrder = errors.New("tenantsnapshot: pass summary does not match the order")

// BuildManifest is the tenant's side of a returned pass (ADR-057 Amendment 9). Nothing is signed
// unless every check passes, in this order:
//
//  1. The summary names the order's chain, lease, snapshot, sequence and volume, its consistency is
//     the order's, and the tenant key is the order's.
//  2. The chunk list is the canonical cut of the stream.
//  3. Every chunk is read back through fetch, its digest is checked, every block is decrypted with
//     its tag verified, the padding is zero, and the content root is recomputed and compared.
//
// Then the tenant's own commit salt and the finalized height it reads (created_at_block) go into the
// manifest, which is encoded and signed with the tenant's key. It returns the manifest, its encoded
// bytes and the signature.
func BuildManifest(order Order, key *compositesig.PrivateKey, dek [32]byte, sum SummaryV1,
	commitSalt [32]byte, finalizedHead uint64, fetch func(uint32) ([]byte, error)) (ManifestV1, []byte, []byte, error) {
	if err := matchOrder(order, key, sum); err != nil {
		return ManifestV1{}, nil, nil, err
	}
	if err := sum.check(); err != nil {
		return ManifestV1{}, nil, nil, err
	}
	s := Summary{StreamLen: sum.StreamLen, ContentRoot: sum.ContentRoot, PassSalt: sum.PassSalt, Chunks: sum.Chunks}
	if err := NewOpener(dek, sum.SnapshotID).Open(s, fetch, io.Discard); err != nil {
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
