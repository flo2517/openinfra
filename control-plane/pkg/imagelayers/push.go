// Package imagelayers splits a tenant's image layers into storage objects and
// stores them (ADR-077 slice L1, tenant side). It has no network code: the
// object store is an interface, so it runs against a fake until the storage
// client (#488) is on main.
package imagelayers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

// ObjectCapBytes is ADR-068's maximum object size (256 MiB). A larger layer is
// stored as an ordered list of objects.
const ObjectCapBytes int64 = 256 << 20

// ObjectStore is the part of the storage client this package needs.
// tenantobjects.Store.Put satisfies it through a small adapter.
type ObjectStore interface {
	Put(ctx context.Context, name string, source io.Reader, nodes []string, replace bool) error
}

// Layer names one layer file. Digest is `sha256:<64 lowercase hex>` and must
// be the digest of the file's bytes.
type Layer struct {
	Digest string
	Path   string
}

// LayerEntry records where one layer's bytes are stored.
type LayerEntry struct {
	Digest  string   `json:"digest"`
	Size    int64    `json:"size"`
	Objects []string `json:"objects"`
}

// Manifest lists every stored layer. It is what the tenant seals into the spec.
//
// CanonicalManifest is the image manifest's own bytes, stored on the same nodes as the layers
// (ADR-077, section 1). The Agent reads it by its digest, so it must be published with the
// layers; without it the Agent cannot open the image. Absent when no canonical manifest was
// written.
type Manifest struct {
	Layers            []LayerEntry `json:"layers"`
	CanonicalManifest *LayerEntry  `json:"canonical_manifest,omitempty"`
}

// PushManifest stores the canonical manifest file at path as one object, under
// manifests/<hex>, on the same nodes as the layers. digest is the digest of the file's bytes; a
// file that does not hash to it is refused before any upload. A file above one object is refused
// too: a manifest is small, and the Agent reads it as one object.
func PushManifest(ctx context.Context, store ObjectStore, path, digest string, nodes []string) (LayerEntry, error) {
	hexPart, err := digestHex(digest)
	if err != nil {
		return LayerEntry{}, err
	}
	if len(nodes) == 0 {
		return LayerEntry{}, errors.New("imagelayers: at least one storage node is required")
	}
	size, err := verifyFileDigest(path, hexPart)
	if err != nil {
		return LayerEntry{}, fmt.Errorf("imagelayers: manifest %s: %w", digest, err)
	}
	if size > ObjectCapBytes {
		return LayerEntry{}, fmt.Errorf("imagelayers: manifest %s is %d bytes, above one object", digest, size)
	}
	name := "manifests/" + hexPart
	if err := putPart(ctx, store, path, name, 0, size, nodes); err != nil {
		return LayerEntry{}, fmt.Errorf("imagelayers: store %s: %w", name, err)
	}
	return LayerEntry{Digest: digest, Size: size, Objects: []string{name}}, nil
}

// PushLayers stores each layer on `nodes` with the default object cap.
// ErrLayerTooLarge is returned before any upload when a layer is above one
// object. The first version refuses such layers until the mirror can serve parts.
var ErrLayerTooLarge = errors.New("imagelayers: layer is larger than 256 MiB; the first version refuses it before any upload")

// PushLayers is the entry point for the CLI. It refuses any layer above one
// object before the first upload, so a refused push writes nothing.
func PushLayers(ctx context.Context, store ObjectStore, layers []Layer, nodes []string) (Manifest, error) {
	for _, layer := range layers {
		info, err := os.Stat(layer.Path)
		if err != nil {
			return Manifest{}, fmt.Errorf("imagelayers: layer %s: %w", layer.Digest, err)
		}
		if info.Size() > ObjectCapBytes {
			return Manifest{}, fmt.Errorf("%w (layer %s is %d bytes)", ErrLayerTooLarge, layer.Digest, info.Size())
		}
	}
	return PushLayersWithCap(ctx, store, layers, nodes, ObjectCapBytes)
}

// PushLayersWithCap is PushLayers with an explicit object cap, for tests and
// for stores with a smaller limit. Each layer is hashed before any object is
// written: a file whose bytes do not match its digest is refused.
func PushLayersWithCap(ctx context.Context, store ObjectStore, layers []Layer, nodes []string, objectCap int64) (Manifest, error) {
	if objectCap <= 0 {
		return Manifest{}, errors.New("imagelayers: the object cap must be positive")
	}
	if len(nodes) == 0 {
		return Manifest{}, errors.New("imagelayers: at least one storage node is required")
	}
	var manifest Manifest
	for _, layer := range layers {
		entry, err := pushLayer(ctx, store, layer, nodes, objectCap)
		if err != nil {
			return Manifest{}, err
		}
		manifest.Layers = append(manifest.Layers, entry)
	}
	return manifest, nil
}

// layerObject is the name pushLayer gives an object.
var layerObject = regexp.MustCompile(`^layers/[0-9a-f]{64}(\.part-[0-9]{3,})?$`)

// IsLayerObject reports whether name is that of a pushed image layer, which
// keeps one ciphertext on its holders: the layer part names one blob and one
// key a layer (ADR-080 Amendment 1).
func IsLayerObject(name string) bool { return layerObject.MatchString(name) }

func pushLayer(ctx context.Context, store ObjectStore, layer Layer, nodes []string, objectCap int64) (LayerEntry, error) {
	hexPart, err := digestHex(layer.Digest)
	if err != nil {
		return LayerEntry{}, err
	}
	size, err := verifyFileDigest(layer.Path, hexPart)
	if err != nil {
		return LayerEntry{}, fmt.Errorf("imagelayers: layer %s: %w", layer.Digest, err)
	}
	entry := LayerEntry{Digest: layer.Digest, Size: size}
	parts := int64(1)
	if size > objectCap {
		parts = (size + objectCap - 1) / objectCap
	}
	for part := int64(0); part < parts; part++ {
		name := "layers/" + hexPart
		if parts > 1 {
			name = fmt.Sprintf("%s.part-%03d", name, part)
		}
		if err := putPart(ctx, store, layer.Path, name, part*objectCap, minInt64(objectCap, size-part*objectCap), nodes); err != nil {
			return LayerEntry{}, fmt.Errorf("imagelayers: store %s: %w", name, err)
		}
		entry.Objects = append(entry.Objects, name)
	}
	return entry, nil
}

func putPart(ctx context.Context, store ObjectStore, path, name string, offset, length int64, nodes []string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return store.Put(ctx, name, io.NewSectionReader(file, offset, length), nodes, false)
}

// verifyFileDigest hashes the whole file and checks it against hexPart,
// returning its size.
func verifyFileDigest(path, hexPart string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	hasher := sha256.New()
	size, err := io.Copy(hasher, file)
	if err != nil {
		return 0, err
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != hexPart {
		return 0, fmt.Errorf("the file hashes to sha256:%s, not the digest it was given", got)
	}
	return size, nil
}

func digestHex(digest string) (string, error) {
	const prefix = "sha256:"
	if len(digest) != len(prefix)+64 || digest[:len(prefix)] != prefix {
		return "", fmt.Errorf("imagelayers: digest must be sha256:<64 lowercase hex>, got %q", digest)
	}
	hexPart := digest[len(prefix):]
	if _, err := hex.DecodeString(hexPart); err != nil || hexPart != lowerHex(hexPart) {
		return "", fmt.Errorf("imagelayers: digest must be lowercase hex, got %q", digest)
	}
	return hexPart, nil
}

func lowerHex(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'F' {
			out[i] = c + ('a' - 'A')
		}
	}
	return string(out)
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
