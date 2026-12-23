package attestobserve

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// ParseExport reads one export file: exactly one JSON object of the format
// observe accepts. Unknown keys, repeated keys, another format and anything
// after the object are refused.
func ParseExport(data []byte) (blockchainbridge.TenantExport, error) {
	var e blockchainbridge.TenantExport
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return e, errors.New("export: not a JSON object")
	}
	seen := map[string]bool{}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return e, fmt.Errorf("export: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			return e, errors.New("export: a key is not a string")
		}
		if seen[key] {
			return e, fmt.Errorf("export: key %q is repeated", key)
		}
		seen[key] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return e, fmt.Errorf("export: %w", err)
		}
		fields[key] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return e, errors.New("export: the object is not closed")
	}
	if _, err := dec.Token(); err != io.EOF {
		return e, errors.New("export: data after the JSON object")
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return e, err
	}
	strict := json.NewDecoder(bytes.NewReader(body))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&e); err != nil {
		return e, fmt.Errorf("export: %w", err)
	}
	if e.Format != blockchainbridge.TenantExportFormat {
		return e, fmt.Errorf("export: format %q is not %q", e.Format, blockchainbridge.TenantExportFormat)
	}
	return e, nil
}
