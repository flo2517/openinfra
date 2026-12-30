package blockchainbridge

// ADR-047 §1 (issue #240): tests for the runtime-metadata reader the
// validator daemon uses to adopt the chain's RoundLength constant. The
// happy path and the failure paths are both pinned here: a reader that
// silently returned a wrong number would put the daemon's rounds out of
// step with the pallet's, which is exactly the disagreement #240 removes.
//
// Two layers of fixtures, deliberately independent of each other:
//
//  1. Hand-built blobs (metadataTestBuilder) encoding the exact SCALE
//     layouts of frame-metadata 23.0.1's v14.rs/v15.rs/v16.rs -- the
//     version-specific fields (v15's pallet docs, v16's
//     associated_types/view_functions/deprecation_info) included, so
//     the version-aware skip logic is exercised field by field. The
//     builder is written from the Rust struct definitions, not from the
//     parser's assumptions.
//  2. The REAL metadata blobs this repo's runtime serves
//     (testdata/metadata-v14.bin, -v15.bin, -v16.bin -- dumped from
//     Runtime::metadata_at_version by a throwaway Rust test and
//     committed as reference fixtures). These are production output, so
//     they catch anything the hand-built layer's reading of the specs
//     got wrong -- which is exactly how the original v15/v16 layout
//     claim was caught in review.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- test-side SCALE encoding ---

type metadataTestBuilder struct {
	buf []byte
}

func (b *metadataTestBuilder) raw(v ...byte) { b.buf = append(b.buf, v...) }

func (b *metadataTestBuilder) byte(v byte) { b.buf = append(b.buf, v) }

func (b *metadataTestBuilder) u32le(v uint32) {
	b.buf = binary.LittleEndian.AppendUint32(b.buf, v)
}

func (b *metadataTestBuilder) u64le(v uint64) {
	b.buf = binary.LittleEndian.AppendUint64(b.buf, v)
}

// compact encodes v in SCALE compact form, all four modes -- the standard
// encoding decodeCompactUint (and every Substrate node) uses. Most values
// in these fixtures stay in single-byte mode; the failure cases push type
// ids past it.
func (b *metadataTestBuilder) compact(v uint32) {
	switch {
	case v < 1<<6:
		b.buf = append(b.buf, byte(v<<2))
	case v < 1<<14:
		encoded := uint16(v<<2) | 1
		b.buf = append(b.buf, byte(encoded), byte(encoded>>8))
	case v < 1<<30:
		b.buf = binary.LittleEndian.AppendUint32(b.buf, uint32(v)<<2|2)
	default:
		bytes := make([]byte, 8)
		binary.LittleEndian.PutUint64(bytes, uint64(v))
		length := 8
		for length > 4 && bytes[length-1] == 0 {
			length--
		}
		b.buf = append(b.buf, byte((length-4)<<2)|3)
		b.buf = append(b.buf, bytes[:length]...)
	}
}

func (b *metadataTestBuilder) str(s string) {
	b.compact(uint32(len(s)))
	b.buf = append(b.buf, s...)
}

func (b *metadataTestBuilder) byteVec(v []byte) {
	b.compact(uint32(len(v)))
	b.buf = append(b.buf, v...)
}

func (b *metadataTestBuilder) optByte(present bool) {
	if present {
		b.byte(1)
	} else {
		b.byte(0)
	}
}

func (b *metadataTestBuilder) stringVec(values ...string) {
	b.compact(uint32(len(values)))
	for _, v := range values {
		b.str(v)
	}
}

// registryPrimitive writes one PortableRegistry entry: a primitive type.
// primitiveTag is scale-info's TypeDefPrimitive sub-index (0 bool, 2 str,
// 5 u32, 6 u64, ...).
func (b *metadataTestBuilder) registryPrimitive(id uint32, primitiveTag byte) {
	b.compact(id)
	b.stringVec()        // path: empty segments
	b.compact(0)         // no type params
	b.byte(5)            // TypeDef::Primitive
	b.byte(primitiveTag) // the primitive itself
	b.stringVec()        // docs
}

// --- frame-metadata v16 deprecation shapes (v16.rs) ---

// itemDeprecationNotDeprecated: ItemDeprecationInfo::NotDeprecated (0).
func (b *metadataTestBuilder) itemDeprecationNotDeprecated() { b.byte(0) }

// itemDeprecationDeprecated: ItemDeprecationInfo::Deprecated { note,
// since } (2) -- exercises the payload-carrying variant.
func (b *metadataTestBuilder) itemDeprecationDeprecated(note, since string) {
	b.byte(2)
	b.str(note)
	b.optByte(true)
	b.str(since)
}

// enumDeprecationEmpty: EnumDeprecationInfo's BTreeMap with no entries.
func (b *metadataTestBuilder) enumDeprecationEmpty() { b.compact(0) }

// enumDeprecationWithDeprecatedVariant: one BTreeMap entry -- variant
// index 3 with VariantDeprecationInfo::Deprecated { note, since } (tag
// 2; there is deliberately no tag 0 in that enum).
func (b *metadataTestBuilder) enumDeprecationWithDeprecatedVariant() {
	b.compact(1)
	b.byte(3) // the deprecated variant's index
	b.byte(2) // VariantDeprecationInfo::Deprecated
	b.str("replaced by v2")
	b.optByte(true)
	b.str("1.2.3")
}

// testMetadataOptions shapes the fixture blob.
type testMetadataOptions struct {
	version          uint32 // metadata version: 14, 15 or 16
	roundLength      uint64 // the constant's value
	roundLengthWidth int    // encoded width in bytes (default 8, u64)
	roundLengthType  uint32 // type id the constant references (default 0: u64)
	omitPallet       bool   // leave the NetworkValidator pallet out entirely
	omitConstant     bool   // pallet present, RoundLength constant missing
}

// buildTestMetadataPayload returns a full RuntimeMetadataPrefixed blob
// (magic + version byte + payload) encoding the given metadata version's
// EXACT PalletMetadata layout:
//
//   - v14 (v14.rs): name, storage, calls, event, constants, error, index.
//   - v15 (v15.rs): the same plus `docs` after `index`.
//   - v16 (v16.rs): `associated_types` + `view_functions` before `index`,
//     `docs` + `deprecation_info` after it; storage entries, call/event/
//     error metadata and constants each carry a trailing deprecation_info.
//
// The type registry (version-independent) covers every TypeDef variant;
// the "System" pallet is populated (plain + map storage entries,
// constants, docs, associated types, view functions, both
// ItemDeprecationInfo variants, a non-empty EnumDeprecationInfo) so the
// skip logic is exercised on a non-target pallet before the reader
// reaches NetworkValidator.
func buildTestMetadataPayload(opts testMetadataOptions) []byte {
	b := &metadataTestBuilder{}

	// --- types: PortableRegistry with 12 entries (identical across v14/v15/v16) ---
	b.compact(12)
	b.registryPrimitive(0, 6) // u64 -- RoundLength's type by default
	b.registryPrimitive(1, 5) // u32
	b.registryPrimitive(2, 0) // bool

	// 3: composite with two fields (named, and with a type_name + docs).
	b.compact(3)
	b.stringVec("fixtures::Composite")
	b.compact(0)
	b.byte(0) // TypeDef::Composite
	b.compact(2)
	// field "a": u32
	b.optByte(true)
	b.str("a")
	b.compact(1)
	b.optByte(false)
	b.stringVec()
	// field "b": bool, carrying a type_name and docs
	b.optByte(false)
	b.compact(2)
	b.optByte(true)
	b.str("bool")
	b.stringVec("doc for b")
	// composite docs
	b.stringVec()

	// 4: variant with two variants.
	b.compact(4)
	b.stringVec("fixtures::Variant")
	b.compact(0)
	b.byte(1) // TypeDef::Variant
	b.compact(2)
	b.str("A")
	b.compact(1)
	b.optByte(false)
	b.compact(0) // field type: u64
	b.optByte(false)
	b.stringVec()
	b.byte(0) // variant index
	b.stringVec()
	b.str("B")
	b.compact(0)
	b.byte(1)
	b.stringVec()
	b.stringVec()

	// 5: sequence of u32.
	b.compact(5)
	b.stringVec()
	b.compact(0)
	b.byte(2)
	b.compact(1)
	b.stringVec()

	// 6: array [bool; 32].
	b.compact(6)
	b.stringVec()
	b.compact(0)
	b.byte(3)
	b.u32le(32)
	b.compact(2)
	b.stringVec()

	// 7: tuple (u64, u32).
	b.compact(7)
	b.stringVec()
	b.compact(0)
	b.byte(4)
	b.compact(2)
	b.compact(0)
	b.compact(1)
	b.stringVec()

	// 8: Compact<u32>.
	b.compact(8)
	b.stringVec()
	b.compact(0)
	b.byte(6)
	b.compact(1)
	b.stringVec()

	// 9: BitSequence<u32, Lsb0> -- two type ids, no payload.
	b.compact(9)
	b.stringVec()
	b.compact(0)
	b.byte(7)
	b.compact(1)
	b.compact(2)
	b.stringVec()

	// 10: str primitive (a non-integer primitive, for the failure tests).
	b.registryPrimitive(10, 2)

	// 11: generic composite with one type parameter.
	b.compact(11)
	b.stringVec("fixtures::Generic")
	b.compact(1) // one type param
	b.str("T")
	b.optByte(true)
	b.compact(2)
	b.byte(0) // composite
	b.compact(1)
	b.optByte(false)
	b.compact(0)
	b.optByte(false)
	b.stringVec()
	b.stringVec()

	// --- pallets ---
	b.compact(2)

	// "System": a fully populated non-target pallet -- the reader must
	// skip every one of its fields, version-specifically, before it can
	// read NetworkValidator's name.
	b.str("System")
	b.optByte(true) // storage: Some
	b.str("System") // prefix
	b.compact(2)    // two entries
	b.str("Account")
	b.byte(0) // modifier: Optional
	b.byte(0) // StorageEntryType::Plain
	b.compact(0)
	b.byteVec([]byte{0}) // default
	b.stringVec("docs")  // docs
	if opts.version >= 16 {
		b.itemDeprecationNotDeprecated()
	}
	b.str("X")
	b.byte(1) // modifier: Default
	b.byte(1) // StorageEntryType::Map
	b.compact(2)
	b.byte(2)    // Blake2_128
	b.byte(5)    // Twox64Concat
	b.compact(1) // key type
	b.compact(0) // value type
	b.byteVec([]byte{1, 2, 3})
	b.stringVec()
	if opts.version >= 16 {
		// The payload-carrying ItemDeprecationInfo variant.
		b.itemDeprecationDeprecated("superseded", "2.0.0")
	}
	b.optByte(true) // calls: Some
	b.compact(1)
	if opts.version >= 16 {
		b.enumDeprecationEmpty()
	}
	b.optByte(true) // event: Some
	b.compact(2)
	if opts.version >= 16 {
		b.enumDeprecationWithDeprecatedVariant()
	}
	b.compact(1) // one constant
	b.str("BlockLength")
	b.compact(0)
	b.byteVec(make([]byte, 8))
	b.stringVec()
	if opts.version >= 16 {
		b.itemDeprecationNotDeprecated()
	}
	b.optByte(true) // error: Some
	b.compact(3)
	if opts.version >= 16 {
		b.enumDeprecationEmpty()
	}
	if opts.version >= 16 {
		// associated_types: one entry.
		b.compact(1)
		b.str("Balance")
		b.compact(0)
		b.stringVec("the balance type")
		// view_functions: one entry with one input.
		b.compact(1)
		b.raw(make([]byte, 32)...) // method id
		b.str("total_issuance")
		b.compact(1) // one input
		b.str("at")
		b.compact(1) // input type: u32
		b.compact(0) // output type: u64
		b.stringVec("docs")
		b.itemDeprecationNotDeprecated()
	}
	b.byte(0) // index
	if opts.version >= 15 {
		b.stringVec("System pallet docs", "second line")
	}
	if opts.version >= 16 {
		b.itemDeprecationNotDeprecated()
	}

	// "NetworkValidator": the pallet under test.
	if !opts.omitPallet {
		b.str(networkValidatorPalletName)
		b.optByte(false) // storage: None
		b.optByte(true)  // calls: Some
		b.compact(5)
		if opts.version >= 16 {
			b.enumDeprecationEmpty()
		}
		b.optByte(true) // event: Some
		b.compact(6)
		if opts.version >= 16 {
			b.enumDeprecationEmpty()
		}
		constantCount := uint32(1) // a non-target constant always comes first
		if !opts.omitConstant {
			constantCount = 2
		}
		b.compact(constantCount)
		// "Alpha": a non-target u32 constant the reader must skip over.
		b.str("Alpha")
		b.compact(1)
		b.byteVec([]byte{7, 0, 0, 0})
		b.stringVec()
		if opts.version >= 16 {
			b.itemDeprecationNotDeprecated()
		}
		if !opts.omitConstant {
			b.str(roundLengthConstantName)
			b.compact(opts.roundLengthType)
			// The value's SCALE width must match the referenced type's
			// width; the failure cases deliberately disagree with it.
			value := make([]byte, opts.roundLengthWidth)
			if opts.roundLengthWidth >= 8 {
				binary.LittleEndian.PutUint64(value, opts.roundLength)
			} else {
				binary.LittleEndian.PutUint32(value, uint32(opts.roundLength))
			}
			b.byteVec(value)
			b.stringVec()
			if opts.version >= 16 {
				b.itemDeprecationNotDeprecated()
			}
		}
		b.optByte(true) // error: Some
		b.compact(7)
		if opts.version >= 16 {
			b.enumDeprecationEmpty()
		}
		if opts.version >= 16 {
			b.compact(0) // associated_types: empty
			b.compact(0) // view_functions: empty
		}
		b.byte(16) // index -- the real pallet index, for good measure
		if opts.version >= 15 {
			b.stringVec() // docs: empty
		}
		if opts.version >= 16 {
			b.itemDeprecationNotDeprecated()
		}
	}

	// --- prefix: magic + version byte ---
	out := make([]byte, 0, len(b.buf)+5)
	out = append(out, metadataMagic[:]...)
	out = append(out, byte(opts.version))
	out = append(out, b.buf...)
	return out
}

func buildDefaultTestMetadata(version uint32, roundLength uint64) []byte {
	return buildTestMetadataPayload(testMetadataOptions{
		version:          version,
		roundLength:      roundLength,
		roundLengthWidth: 8,
		roundLengthType:  0,
	})
}

// readTestdataFixture reads a committed reference fixture. Tests run in
// the package directory; testdata/ is Go's conventional location.
func readTestdataFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read testdata fixture %q: %v", name, err)
	}
	return data
}

// --- direct parser tests ---

func TestRoundLengthFromMetadataReadsTheConstant(t *testing.T) {
	// The same fixture content under each version's EXACT layout -- v15's
	// pallet docs, v16's associated_types/view_functions/deprecation_info
	// included -- must yield the same constant. (The original version of
	// this test overwrote the v14 payload's version byte to fake v15/v16;
	// review #268 correctly caught that as encoding the parser's own
	// wrong "one layout fits all" assumption. These fixtures are built
	// from frame-metadata 23.0.1's struct definitions instead.)
	for _, version := range []uint32{14, 15, 16} {
		payload := buildDefaultTestMetadata(version, 100)
		got, err := roundLengthFromMetadata(payload[5:], version)
		if err != nil {
			t.Fatalf("v%d: roundLengthFromMetadata: %v", version, err)
		}
		if got != 100 {
			t.Fatalf("v%d: got %d, want 100", version, got)
		}
	}
	// The value is really read from the blob, not assumed: 250 in, 250 out.
	got, err := roundLengthFromMetadata(buildDefaultTestMetadata(16, 250)[5:], 16)
	if err != nil {
		t.Fatalf("roundLengthFromMetadata(250): %v", err)
	}
	if got != 250 {
		t.Fatalf("got %d, want 250", got)
	}
}

// TestRoundLengthFromMetadataParsesRealRuntimeMetadata is the
// load-bearing fixture test: the real metadata blobs this repo's runtime
// (polkadot-sdk 2606.0.0 -> sp-metadata-ir, which serves [14, 15, 16])
// produces -- dumped from Runtime::metadata_at_version by a throwaway
// Rust test and committed under testdata/. The daemon picks the highest
// supported version (16 today), so the v16 fixture is the exact blob the
// daemon parses against a live chain; v14/v15 pin the other two paths.
// The pre-fix reader (one v14-shaped skip for all versions) fails these
// fixtures -- that failure is what review #268 demonstrated and what
// this test now guards against regressing.
func TestRoundLengthFromMetadataParsesRealRuntimeMetadata(t *testing.T) {
	for _, fixture := range []struct {
		version uint32
		file    string
	}{
		{14, "metadata-v14.bin"},
		{15, "metadata-v15.bin"},
		{16, "metadata-v16.bin"},
	} {
		t.Run(fmt.Sprintf("v%d", fixture.version), func(t *testing.T) {
			blob := readTestdataFixture(t, fixture.file)
			if len(blob) < 5 {
				t.Fatalf("fixture %s is %d bytes, too short for a metadata prefix", fixture.file, len(blob))
			}
			if !bytes.Equal(blob[:4], metadataMagic[:]) {
				t.Fatalf("fixture %s does not start with the metadata magic", fixture.file)
			}
			if blob[4] != byte(fixture.version) {
				t.Fatalf("fixture %s carries version byte %d, want %d -- regenerate it", fixture.file, blob[4], fixture.version)
			}
			got, err := roundLengthFromMetadata(blob[5:], fixture.version)
			if err != nil {
				t.Fatalf("roundLengthFromMetadata(%s): %v", fixture.file, err)
			}
			if got != 100 {
				t.Fatalf("got %d, want 100 -- the runtime's ValidatorRoundLength", got)
			}
		})
	}
}

// MinQuorum is read from the same real blobs.
func TestMinQuorumFromMetadataMatchesTheRuntime(t *testing.T) {
	for _, version := range []uint32{14, 15, 16} {
		blob := readTestdataFixture(t, fmt.Sprintf("metadata-v%d.bin", version))
		got, err := constantFromMetadata(blob[5:], version, networkValidatorPalletName, minQuorumConstantName)
		if err != nil {
			t.Fatalf("v%d: constantFromMetadata: %v", version, err)
		}
		if got != uint64(NetworkValidatorMinQuorum) {
			t.Fatalf("v%d: MinQuorum = %d, want %d", version, got, NetworkValidatorMinQuorum)
		}
	}
}

func TestRoundLengthFromMetadataRejectsUnexpectedShapes(t *testing.T) {
	cases := []struct {
		name string
		opts testMetadataOptions
	}{
		{"pallet missing entirely", testMetadataOptions{version: 14, roundLength: 100, roundLengthWidth: 8, roundLengthType: 0, omitPallet: true}},
		{"constant missing", testMetadataOptions{version: 14, roundLength: 100, roundLengthWidth: 8, roundLengthType: 0, omitConstant: true}},
		{"constant typed as str", testMetadataOptions{version: 14, roundLength: 100, roundLengthWidth: 8, roundLengthType: 10}},
		{"constant type id unknown", testMetadataOptions{version: 14, roundLength: 100, roundLengthWidth: 8, roundLengthType: 99}},
		{"value wider than its type", testMetadataOptions{version: 14, roundLength: 100, roundLengthWidth: 16, roundLengthType: 0}},
		{"value narrower than its type", testMetadataOptions{version: 14, roundLength: 100, roundLengthWidth: 4, roundLengthType: 0}},
		// The same shapes under v16, where the pallet layout differs --
		// the failure paths must be version-independent.
		{"v16 pallet missing entirely", testMetadataOptions{version: 16, roundLength: 100, roundLengthWidth: 8, roundLengthType: 0, omitPallet: true}},
		{"v16 constant missing", testMetadataOptions{version: 16, roundLength: 100, roundLengthWidth: 8, roundLengthType: 0, omitConstant: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := buildTestMetadataPayload(tc.opts)[5:]
			if _, err := roundLengthFromMetadata(payload, tc.opts.version); err == nil {
				t.Fatal("expected an error, got none")
			}
		})
	}
	// A truncated blob must fail, never yield a partial value.
	full := buildDefaultTestMetadata(16, 100)[5:]
	if _, err := roundLengthFromMetadata(full[:len(full)/2], 16); err == nil {
		t.Fatal("expected an error on a truncated blob")
	}
	// An unknown TypeDef tag must fail rather than be guessed past.
	unknownTag := append([]byte{}, compactUint(1)...)  // one registry entry
	unknownTag = append(unknownTag, compactUint(0)...) // id 0
	unknownTag = append(unknownTag, 0, 0, 99)          // empty path, no params, TypeDef tag 99
	if _, err := roundLengthFromMetadata(unknownTag, 14); err == nil {
		t.Fatal("expected an error on an unknown type def tag")
	}
}

func TestPickSupportedMetadataVersion(t *testing.T) {
	cases := []struct {
		offered []uint32
		want    uint32
		found   bool
	}{
		{[]uint32{14, 15, 16}, 16, true},
		{[]uint32{16, 15, 14}, 16, true}, // order does not matter
		{[]uint32{14, 15}, 15, true},
		{[]uint32{13, 14}, 14, true},
		{[]uint32{17}, 0, false},
		{[]uint32{12, 13}, 0, false},
		{nil, 0, false},
	}
	for _, tc := range cases {
		got, found := pickSupportedMetadataVersion(tc.offered)
		if got != tc.want || found != tc.found {
			t.Fatalf("pickSupportedMetadataVersion(%v) = (%d, %v), want (%d, %v)", tc.offered, got, found, tc.want, tc.found)
		}
	}
}

// --- RPC-level tests ---

// fakeMetadataChain answers the two runtime API calls the reader makes,
// with configurable version list and per-version blobs -- the same fake-
// server-over-real-HTTP spirit as run_test.go's fakeChain.
type fakeMetadataChain struct {
	versions   []uint32
	blobFor    map[uint32][]byte // version -> full prefixed blob; missing key => None
	rpcErr     bool
	lastMethod string
	lastParam  []byte
}

func (f *fakeMetadataChain) handler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     uint64          `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	response := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if f.rpcErr {
		response["error"] = map[string]any{"code": -32000, "message": "fake chain is down"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
		return
	}
	var params []string
	_ = json.Unmarshal(req.Params, &params)
	f.lastMethod = req.Method
	result := "0x"
	switch req.Method {
	case "state_call":
		if len(params) >= 2 {
			f.lastMethod = params[0]
			// state_call's data parameter is hex with a 0x prefix.
			if decoded, err := hex.DecodeString(strings.TrimPrefix(params[1], "0x")); err == nil {
				f.lastParam = decoded
			}
		}
		switch f.lastMethod {
		case "Metadata_metadata_versions":
			encoded := compactUint(uint64(len(f.versions)))
			for _, version := range f.versions {
				encoded = binary.LittleEndian.AppendUint32(encoded, version)
			}
			result = "0x" + hex.EncodeToString(encoded)
		case "Metadata_metadata_at_version":
			if len(f.lastParam) != 4 {
				result = "0x00"
				break
			}
			version := binary.LittleEndian.Uint32(f.lastParam)
			blob, ok := f.blobFor[version]
			if !ok {
				result = "0x00" // None: version not actually served
				break
			}
			// Option<OpaqueMetadata> = Some(compact length + prefixed blob).
			encoded := append([]byte{1}, compactUint(uint64(len(blob)))...)
			encoded = append(encoded, blob...)
			result = "0x" + hex.EncodeToString(encoded)
		default:
			http.Error(w, "unexpected runtime API "+f.lastMethod, http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "unexpected RPC method "+req.Method, http.StatusBadRequest)
		return
	}
	response["result"] = result
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func startFakeMetadataChain(t *testing.T, fake *fakeMetadataChain) *RPCClient {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(fake.handler))
	t.Cleanup(server.Close)
	client, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("new RPC client: %v", err)
	}
	return client
}

func TestNetworkValidatorRoundLengthReadsFromTheChain(t *testing.T) {
	// The happy path against the REAL v16 blob the chain serves today:
	// the daemon negotiates versions, picks 16, and must come away with
	// the runtime's actual RoundLength over the full state_call path.
	client := startFakeMetadataChain(t, &fakeMetadataChain{
		versions: []uint32{16, 15, 14},
		blobFor: map[uint32][]byte{
			16: readTestdataFixture(t, "metadata-v16.bin"),
			15: readTestdataFixture(t, "metadata-v15.bin"),
			14: readTestdataFixture(t, "metadata-v14.bin"),
		},
	})
	got, err := client.NetworkValidatorRoundLength(context.Background())
	if err != nil {
		t.Fatalf("NetworkValidatorRoundLength: %v", err)
	}
	if got != 100 {
		t.Fatalf("got %d, want 100", got)
	}
}

func TestNetworkValidatorRoundLengthFollowsTheChainValue(t *testing.T) {
	// A chain configured for a different round length must be adopted
	// as-is: the daemon's agreement with the chain is the whole point.
	client := startFakeMetadataChain(t, &fakeMetadataChain{
		versions: []uint32{15},
		blobFor:  map[uint32][]byte{15: buildDefaultTestMetadata(15, 250)},
	})
	got, err := client.NetworkValidatorRoundLength(context.Background())
	if err != nil {
		t.Fatalf("NetworkValidatorRoundLength: %v", err)
	}
	if got != 250 {
		t.Fatalf("got %d, want 250", got)
	}
}

func TestNetworkValidatorRoundLengthFailsLoudly(t *testing.T) {
	cases := []struct {
		name string
		fake *fakeMetadataChain
	}{
		{
			"chain offers only unparseable versions",
			&fakeMetadataChain{versions: []uint32{13, 12}},
		},
		{
			"advertised version serves None",
			&fakeMetadataChain{versions: []uint32{16}, blobFor: map[uint32][]byte{}},
		},
		{
			"zero round length",
			&fakeMetadataChain{
				versions: []uint32{16},
				blobFor:  map[uint32][]byte{16: buildDefaultTestMetadata(16, 0)},
			},
		},
		{
			"RPC error",
			&fakeMetadataChain{versions: []uint32{16}, rpcErr: true},
		},
		{
			"opaque blob with a broken magic",
			&fakeMetadataChain{
				versions: []uint32{16},
				blobFor: map[uint32][]byte{
					16: append([]byte("BADM"), buildDefaultTestMetadata(16, 100)[4:]...),
				},
			},
		},
		{
			"opaque blob whose version byte disagrees",
			&fakeMetadataChain{
				versions: []uint32{16},
				blobFor:  map[uint32][]byte{16: buildDefaultTestMetadata(15, 100)}, // serves a v15 blob for v16
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := startFakeMetadataChain(t, tc.fake)
			if _, err := client.NetworkValidatorRoundLength(context.Background()); err == nil {
				t.Fatal("expected an error, got none")
			}
		})
	}
}
