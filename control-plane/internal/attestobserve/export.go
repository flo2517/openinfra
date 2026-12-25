package attestobserve

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/tenantcall"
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
	if err := checkExportFields(fields); err != nil {
		return e, err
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

// exportKeys are the export's keys, spelled exactly. A key in another letter
// case, a missing key, or an extra one is refused before any field is read.
var exportKeys = []string{
	"format", "host", "genesis", "anchor", "anchor_number", "lease", "provider",
	"provider_key_history", "consumer", "bridge", "resource_hash", "state", "end",
	"terminal_block", "end_reason", "end_block", "scheduled_at", "scope", "answer", "head", "head_hash",
	"head_state", "head_terminal_block", "head_end_reason", "head_end_block",
}

// optionalExportKeys may be absent; every other key is required.
var optionalExportKeys = []string{"answer_reason"}

var (
	knownStates  = []string{"created", "active", "completed", "expired", "disputed"}
	knownScopes  = []string{"consumer-signed", "custodial", "not-verified"}
	knownAnswers = []string{"holds", "completed-by-other", "not-verified"}
	knownEnds    = []string{
		blockchainbridge.EndReasonNone, blockchainbridge.EndReasonNotRecorded,
		tenantcall.EndTenantStopped.String(), tenantcall.EndProviderClosed.String(), tenantcall.EndTermOver.String(),
		tenantcall.EndGovernanceRuling.String(), tenantcall.EndCancelledBeforeStart.String(), tenantcall.EndAbandonedBeforeStart.String(),
	}
)

func checkExportFields(fields map[string]json.RawMessage) error {
	allowed := map[string]bool{}
	for _, k := range append(append([]string{}, exportKeys...), optionalExportKeys...) {
		allowed[k] = true
	}
	for key, raw := range fields {
		if !allowed[key] {
			return fmt.Errorf("export: key %q is not an export key (names are exact, lower case)", key)
		}
		if string(bytes.TrimSpace(raw)) == "null" {
			return fmt.Errorf("export: key %q is null", key)
		}
	}
	for _, key := range exportKeys {
		if _, ok := fields[key]; !ok {
			return fmt.Errorf("export: key %q is missing", key)
		}
	}
	var values struct {
		State     string `json:"state"`
		HeadState string `json:"head_state"`
		Scope     string `json:"scope"`
		Answer    string `json:"answer"`
		End       string `json:"end_reason"`
		HeadEnd   string `json:"head_end_reason"`
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &values); err != nil {
		return fmt.Errorf("export: %w", err)
	}
	if !contains(knownStates, values.State) {
		return fmt.Errorf("export: state %q is not a known state", values.State)
	}
	if !contains(knownStates, values.HeadState) {
		return fmt.Errorf("export: head_state %q is not a known state", values.HeadState)
	}
	if !contains(knownScopes, values.Scope) {
		return fmt.Errorf("export: scope %q is not a known scope", values.Scope)
	}
	if !contains(knownAnswers, values.Answer) {
		return fmt.Errorf("export: answer %q is not a known answer", values.Answer)
	}
	if !contains(knownEnds, values.End) {
		return fmt.Errorf("export: end_reason %q is not a known end reason", values.End)
	}
	if !contains(knownEnds, values.HeadEnd) {
		return fmt.Errorf("export: head_end_reason %q is not a known end reason", values.HeadEnd)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
