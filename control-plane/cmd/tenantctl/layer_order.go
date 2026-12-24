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

// orderLayersByDiffIDs matches every layer file to the config's rootfs.diff_ids by the value
// of its uncompressed content, and returns the layers in the order of the config. A layer no
// diff id names, a diff id no layer matches, or two layers with one value is refused, and the
// refusal names the layer or the diff id. The layers are read from their folder in name order,
// which is the compressed digest, not the image's order, so the order must come from the config.
func orderLayersByDiffIDs(layers []imagelayers.Layer, diffIDs []string) ([]imagelayers.Layer, error) {
	byValue := make(map[string]imagelayers.Layer, len(layers))
	for _, layer := range layers {
		value, err := uncompressedDigest(layer.Path)
		if err != nil {
			return nil, fmt.Errorf("layer %s: %w", layer.Digest, err)
		}
		if other, dup := byValue[value]; dup {
			return nil, fmt.Errorf("layers %s and %s have the same uncompressed content %s", other.Digest, layer.Digest, value)
		}
		byValue[value] = layer
	}
	if len(diffIDs) != len(layers) {
		return nil, fmt.Errorf("--config names %d rootfs.diff_ids for %d layers; Docker would refuse the image on the provider", len(diffIDs), len(layers))
	}
	ordered := make([]imagelayers.Layer, 0, len(diffIDs))
	used := make(map[string]bool, len(diffIDs))
	for i, id := range diffIDs {
		layer, ok := byValue[id]
		if !ok {
			return nil, fmt.Errorf("rootfs.diff_ids[%d] %s matches no layer: the layer for it is missing, or a layer has a wrong value", i, id)
		}
		if used[id] {
			return nil, fmt.Errorf("rootfs.diff_ids[%d] %s is named twice", i, id)
		}
		used[id] = true
		ordered = append(ordered, layer)
	}
	return ordered, nil
}
