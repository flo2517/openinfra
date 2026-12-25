package main

import (
	"archive/tar"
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

// uncompressedSize returns the bytes a layer unpacks to, under the same bound and member rule.
func uncompressedSize(path string) (int64, error) {
	_, size, err := uncompressed(path)
	return size, err
}

// uncompressedDigest hashes the content of one gzip layer, streamed, as Docker does for a
// diff id. A layer with more than one gzip member is refused: Docker reads one member per
// layer, so the extra bytes would not be the layer Docker sees.
func uncompressedDigest(path string) (string, error) {
	digest, _, err := uncompressed(path)
	return digest, err
}

// uncompressed streams a layer once and returns its diff id and its uncompressed size.
func uncompressed(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	buffered := bufio.NewReader(file)
	zr, err := gzip.NewReader(buffered)
	if err != nil {
		return "", 0, fmt.Errorf("not a gzip layer: %w", err)
	}
	zr.Multistream(false)
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(zr, layerUncompressedCap+1))
	if err != nil {
		return "", 0, fmt.Errorf("gzip: %w", err)
	}
	if n > layerUncompressedCap {
		return "", 0, fmt.Errorf("the uncompressed layer is above %d bytes", layerUncompressedCap)
	}
	if _, err := buffered.Peek(1); err == nil {
		return "", 0, errors.New("the layer holds more than one gzip member")
	} else if !errors.Is(err, io.EOF) {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), n, nil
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

// unpackedWarnBytes is the unpacked size of one image at which publish warns: the Agent's default
// unpacked cap per image (layer_fetch DEFAULT_UNPACKED_CAP_BYTES, 10 GiB). An image above it can be
// refused on a provider that keeps the default. A warning here reaches the customer at publish.
const unpackedWarnBytes int64 = 10 << 30

// unpackedTotal is the bytes the layers unpack to, one count per position the config names, since
// the Agent counts a repeated layer at each position.
func unpackedTotal(ordered []imagelayers.Layer) (int64, error) {
	var total int64
	for _, layer := range ordered {
		size, err := uncompressedSize(layer.Path)
		if err != nil {
			return 0, fmt.Errorf("layer %s: %w", layer.Digest, err)
		}
		total += size
	}
	return total, nil
}

// unpackedWarning is the line publish prints when the image is above the Agent's default, or "".
func unpackedWarning(total int64) string {
	if total <= unpackedWarnBytes {
		return ""
	}
	return fmt.Sprintf("warning: the image unpacks to %d bytes (%.2f GiB). An Agent accepts 10 GiB of unpacked layers per image by default, so a provider may refuse this image. A provider can raise its limit.", total, float64(total)/float64(1<<30))
}

// leftOutLayers names the layer files the config does not name: they are not pushed.
func leftOutLayers(layers []imagelayers.Layer, ordered []imagelayers.Layer) []imagelayers.Layer {
	used := make(map[string]bool, len(ordered))
	for _, layer := range ordered {
		used[layer.Digest] = true
	}
	var out []imagelayers.Layer
	for _, layer := range layers {
		if !used[layer.Digest] {
			out = append(out, layer)
		}
	}
	return out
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

// maxImageEntries is the most tar entries an image may hold, summed over its layers at each
// position: the Agent refuses an image above it (layer_fetch MAX_TAR_ENTRIES, 100,000). A variable
// so a test can lower it.
var maxImageEntries int64 = 100000

// tarEntries counts the entries of one gzip layer's tar archive.
func tarEntries(path string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	zr, err := gzip.NewReader(file)
	if err != nil {
		return 0, fmt.Errorf("not a gzip layer: %w", err)
	}
	reader := tar.NewReader(zr)
	var count int64
	for {
		_, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return count, nil
		}
		if err != nil {
			return 0, fmt.Errorf("tar: %w", err)
		}
		count++
	}
}

// entryCount is the tar entries of the image, one count per position the config names, since the
// Agent counts a repeated layer at each position.
func entryCount(ordered []imagelayers.Layer) (int64, error) {
	var total int64
	for _, layer := range ordered {
		n, err := tarEntries(layer.Path)
		if err != nil {
			return 0, fmt.Errorf("layer %s: %w", layer.Digest, err)
		}
		total += n
	}
	return total, nil
}

// entriesWarning is the line publish prints when the image holds more entries than half the Agent's
// limit, or "". The Agent counts every 512-byte header, long-name and PAX ones included; Go's reader
// hides the last two, so the count here can run low. Warning from half the limit covers that gap.
// A provider can raise its limit (OPENINFRA_AGENT_IMAGE_LAYERS_MAX_ENTRIES), so the text says "may".
func entriesWarning(entries int64) string {
	if entries <= maxImageEntries/2 {
		return ""
	}
	return fmt.Sprintf("warning: the image holds %d tar entries (about). An Agent refuses an image above %d entries unless its provider raised the limit, so a provider may refuse this image: merge the small files into fewer layers.", entries, maxImageEntries)
}

// entriesNote is the publish line about the image's tar entries: a warning above the limit, or a
// note that they could not be counted. The count is a warning, not a check, so publish goes on:
// a layer that is not a tar archive is counted as unreadable, and the Agent refuses it on its own.
func entriesNote(ordered []imagelayers.Layer) string {
	entries, err := entryCount(ordered)
	if err != nil {
		return fmt.Sprintf("note: the tar entries were not counted: %v", err)
	}
	return entriesWarning(entries)
}
