package tenantobjects

// The read grant of ADR-068 Amendment 1: the tenant lets one reader, such as
// the Agent running one of its images, read named blobs, read only, until a
// date. A storage node accepts it over a TLS connection made with the reader's
// key (provider-agent/crates/agent-storage/src/grant.rs checks it).

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/tenantsecrets"
)

const (
	// GrantContext is the composite signature's surface context.
	GrantContext = "openinfra/storage-read-grant/v1"
	// MaxGrantBlobs is the most blobs one grant names.
	MaxGrantBlobs = 512
	// MaxGrantLifetime is the longest a grant is made for. A node accepts one
	// day more, so that its clock and the tenant's may differ.
	MaxGrantLifetime = 30 * 24 * time.Hour
)

// GrantKey signs read grants: the composite of the storage client key and an
// ML-DSA-65 key kept beside it (ADR-050 §1). TLS uses the Ed25519 half alone.
type GrantKey struct {
	key *compositesig.PrivateKey
}

// NewGrantKey joins the storage key and the 32-byte ML-DSA seed. The caller
// keeps ownership of both.
func NewGrantKey(storage ed25519.PrivateKey, mldsaSeed []byte) (*GrantKey, error) {
	if len(storage) != ed25519.PrivateKeySize || len(mldsaSeed) != compositesig.MLDSASeedSize {
		return nil, errors.New("tenantobjects: a grant key needs the storage key and a 32-byte ML-DSA seed")
	}
	seed := append(storage.Seed(), mldsaSeed...)
	defer clear(seed)
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: grant key: %w", err)
	}
	return &GrantKey{key: key}, nil
}

// PublicKey is the composite public key, which a grant carries.
func (k *GrantKey) PublicKey() []byte { return k.key.PublicKey() }

// ID is what a node operator lists as the tenant's `grant_key_id`.
func (k *GrantKey) ID() string {
	id := k.key.ShortID()
	return hex.EncodeToString(id[:])
}

// Wipe zeroes what can be of the key, which cannot sign afterwards.
func (k *GrantKey) Wipe() { k.key.Wipe() }

// GrantTerms says who may read and until when.
type GrantTerms struct {
	// Reader is the Ed25519 key the reader connects with: an Agent's identity
	// key.
	Reader [32]byte
	// Lease is the lease the reader serves, on the chain of Genesis. The
	// reader and the node check both; the node serves nothing once the lease
	// is over.
	Lease   uint64
	Genesis [32]byte
	// NotAfter is when nodes stop honouring the grant.
	NotAfter time.Time
}

// Delegated is one object of a grant, with what its reader needs to fetch and
// open it. Key is the object's data key: it belongs only inside something
// sealed for the reader, never in the clear, and the caller zeroes it.
type Delegated struct {
	Name     string
	ObjectID [tenantsecrets.ObjectIDSize]byte
	Key      tenantsecrets.DEK
	// Size is the plaintext size; BlobSize that of the stored blob.
	Size     uint64
	BlobID   Hash
	BlobSize uint64
	Holders  []string
}

// Delegate signs a grant to read the named objects, and returns it with what
// the reader needs for each, in the order of names.
func (s *Store) Delegate(names []string, key *GrantKey, terms GrantTerms) (*storagev1.ReadGrant, []Delegated, error) {
	if s.root == nil {
		return nil, nil, errors.New("tenantobjects: delegate needs the secrets root")
	}
	if key == nil {
		return nil, nil, errors.New("tenantobjects: delegate needs the grant key")
	}
	if len(names) == 0 || len(names) > MaxGrantBlobs {
		return nil, nil, fmt.Errorf("tenantobjects: a grant names 1 to %d objects", MaxGrantBlobs)
	}
	if lifetime := time.Until(terms.NotAfter); lifetime <= 0 || lifetime > MaxGrantLifetime {
		return nil, nil, fmt.Errorf("tenantobjects: a grant must expire within %d days from now", int(MaxGrantLifetime.Hours()/24))
	}
	loaded, err := s.load()
	if err != nil {
		return nil, nil, err
	}
	objects := make([]Delegated, 0, len(names))
	fail := func(err error) (*storagev1.ReadGrant, []Delegated, error) {
		for i := range objects {
			objects[i].Key.Zero()
		}
		return nil, nil, err
	}
	granted := make([]*storagev1.GrantedBlob, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			return fail(fmt.Errorf("tenantobjects: %q is named twice", name))
		}
		seen[name] = true
		e, ok := loaded.Objects[name]
		if !ok {
			return fail(fmt.Errorf("%w: %q", ErrNoSuchObject, name))
		}
		if len(e.BlobID) != len(Hash{}) || len(e.ObjectID) != tenantsecrets.ObjectIDSize || e.Size > MaxObjectSize {
			return fail(fmt.Errorf("tenantobjects: the index entry of %q is damaged", name))
		}
		if err := checkEntry(s.root, name, e); err != nil {
			return fail(err)
		}
		id := [tenantsecrets.ObjectIDSize]byte(e.ObjectID)
		dataKey, err := s.root.UnwrapObjectKey(id, e.WrappedKey)
		if err != nil {
			return fail(err)
		}
		object := Delegated{
			Name: name, ObjectID: id, Key: dataKey, Size: e.Size,
			BlobID: Hash(e.BlobID), BlobSize: blobSize(e.Size), Holders: append([]string(nil), e.Holders...),
		}
		objects = append(objects, object)
		granted = append(granted, &storagev1.GrantedBlob{BlobId: object.BlobID[:], SizeBytes: object.BlobSize})
	}
	grant, err := signGrant(key, terms, granted)
	if err != nil {
		return fail(err)
	}
	return grant, objects, nil
}

// signGrant encodes and signs the body; the signature covers those exact bytes.
func signGrant(key *GrantKey, terms GrantTerms, blobs []*storagev1.GrantedBlob) (*storagev1.ReadGrant, error) {
	public := key.PublicKey()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&storagev1.ReadGrantBody{
		GenesisHash:  terms.Genesis[:],
		TenantKey:    public[:ed25519.PublicKeySize],
		ReaderKey:    terms.Reader[:],
		LeaseId:      terms.Lease,
		NotAfterUnix: uint64(terms.NotAfter.Unix()), //nolint:gosec // in the future
		Blobs:        blobs,
	})
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: encode the grant: %w", err)
	}
	signature, err := key.key.Sign(GrantContext, body)
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: sign the grant: %w", err)
	}
	return &storagev1.ReadGrant{Body: body, PublicKey: public, Signature: signature}, nil
}
