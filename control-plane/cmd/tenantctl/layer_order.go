package main

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/openinfra/network/pkg/imagelayers"
)

// layerUncompressedCap bounds the uncompressed size of one layer that publish reads. A small
// gzip can hold gigabytes, so the hash stops here and the layer is refused. ADR-077 proposes
// 16 GiB as the image size cap; a variable so a test can lower it.
var layerUncompressedCap int64 = 16 << 30

// configDiffIDs returns the rootfs.diff_ids of an image config, in order.
func configDiffIDs(configPath string) ([]string, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("--config: %w", err)
	}
	var config struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, fmt.Errorf("--config is not an image config: %w", err)
	}
	return config.RootFS.DiffIDs, nil
}

// uncompressedDigest hashes the content of one gzip layer, streamed, as Docker does for a
// diff id. A layer with more than one gzip member is refused: Docker reads one member per
// layer, so the extra bytes would not be the layer Docker sees.
func uncompressedDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	buffered := bufio.NewReader(file)
	zr, err := gzip.NewReader(buffered)
	if err != nil {
		return "", fmt.Errorf("not a gzip layer: %w", err)
	}
	zr.Multistream(false)
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(zr, layerUncompressedCap+1))
	if err != nil {
		return "", fmt.Errorf("gzip: %w", err)
	}
	if n > layerUncompressedCap {
		return "", fmt.Errorf("the uncompressed layer is above %d bytes", layerUncompressedCap)
	}
	if _, err := buffered.Peek(1); err == nil {
		return "", errors.New("the layer holds more than one gzip member")
	} else if !errors.Is(err, io.EOF) {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

// orderLayersByDiffIDs matches the layer files to the config's rootfs.diff_ids by the value of
// their uncompressed content, and returns one layer per diff id, in the config's order. A diff id
// the config repeats is returned at each of its positions: an ordinary image has the same layer
// twice (an empty layer after two steps that change nothing), and the folder holds it once. A
// diff id no layer matches is refused, and the error names it. A layer file no diff id names is
// not part of the image, so it is left out. The layers are read from their folder in name order,
// which is the compressed digest, not the image's order, so the order must come from the config.
func orderLayersByDiffIDs(layers []imagelayers.Layer, diffIDs []string) ([]imagelayers.Layer, error) {
	byValue := make(map[string]imagelayers.Layer, len(layers))
	for _, layer := range layers {
		value, err := uncompressedDigest(layer.Path)
		if err != nil {
			return nil, fmt.Errorf("layer %s: %w", layer.Digest, err)
		}
		if _, seen := byValue[value]; !seen {
			byValue[value] = layer
		}
	}
	if len(diffIDs) == 0 {
		return nil, errors.New("--config names no rootfs.diff_ids; Docker would refuse the image on the provider")
	}
	ordered := make([]imagelayers.Layer, 0, len(diffIDs))
	for i, id := range diffIDs {
		layer, ok := byValue[id]
		if !ok {
			return nil, fmt.Errorf("rootfs.diff_ids[%d] %s matches no layer: the layer for it is missing, or a layer has a wrong value", i, id)
		}
		ordered = append(ordered, layer)
	}
	return ordered, nil
}

// uniqueLayers returns each digest once, in the order it first appears: a layer the image
// repeats is stored once and listed at each position by writeCanonicalManifestOrdered.
func uniqueLayers(layers []imagelayers.Layer) []imagelayers.Layer {
	seen := make(map[string]bool, len(layers))
	var out []imagelayers.Layer
	for _, layer := range layers {
		if !seen[layer.Digest] {
			seen[layer.Digest] = true
			out = append(out, layer)
		}
	}
	return out
}
