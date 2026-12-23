package imagelayers

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Descriptor is one blob named by a manifest.
type Descriptor struct {
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	Digest    string `json:"digest"`
}

// manifestV2 lists the fields in the order the Agent reads them (ADR-077 K1).
type manifestV2 struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        Descriptor   `json:"config"`
	Layers        []Descriptor `json:"layers"`
}

// CanonicalManifest returns the one byte form of a manifest the Agent accepts:
// compact JSON, fields in the fixed order, no HTML escaping, no trailing
// newline. An image copied from elsewhere, in any other form, gets a new digest
// when pushed through here (ADR-077 K1).
func CanonicalManifest(mediaType string, config Descriptor, layers []Descriptor) ([]byte, error) {
	if mediaType == "" {
		return nil, errors.New("imagelayers: a manifest needs a media type")
	}
	if layers == nil {
		layers = []Descriptor{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(manifestV2{SchemaVersion: 2, MediaType: mediaType, Config: config, Layers: layers}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
