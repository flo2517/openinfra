package blockchainbridge

// ADR-047 §1 (issue #240): rounds belong to the runtime, not to the
// daemon. pallet-network-validator defines `round = block_number /
// RoundLength` with `RoundLength` a runtime constant, and enforces the
// round window on submit_evidence/close_round. This file lets the Go
// validator daemon read that constant back from the chain's runtime
// metadata instead of keeping its own copy, so daemon and chain can
// never disagree about which round a block belongs to.
//
// The reader is deliberately minimal: it walks just enough of the SCALE
// metadata to find one pallet constant -- the type registry (skipped
// entry by entry, recording primitive integer widths) and the pallet
// list up to each pallet's constants. Everything after the target
// constant (and every field after the runtime's pallet list) is never
// decoded, so the reader only has to know the encodings of the
// structures on the path to the constant, not all of metadata.
//
// Method: two runtime API calls over JSON-RPC `state_call` --
// `Metadata_metadata_versions` to negotiate a version, then
// `Metadata_metadata_at_version` for that version's blob. The reader
// parses metadata v14, v15 and v16 -- the versions this repo's runtime
// (polkadot-sdk 2606.0.0 -> sp-metadata-ir) actually serves -- and the
// three are NOT layout-identical: v15 adds `docs` after `index` in
// PalletMetadata, and v16 adds `associated_types`/`view_functions`
// (before `index`) plus `docs`/`deprecation_info` (after it), and puts
// a `deprecation_info` on storage entries, call/event/error metadata
// and every constant. The skip functions below are version-aware
// accordingly (frame-metadata 23.0.1's v14.rs/v15.rs/v16.rs are the
// encoding authority; the reference fixtures in testdata/ are the real
// blobs this repo's runtime serves, and the Go tests parse all three).
// A chain offering a version outside {14, 15, 16} -- a future v17+, or
// none at all -- makes NetworkValidatorRoundLength fail, and the daemon
// falls back to its documented default: see
// internal/networkvalidator's ResolveRoundLength.
//
// This file's methods hang off RPCClient (defined in rpc.go) rather than
// living there themselves: this change keeps rpc.go untouched, and Go
// allows same-package methods in any file of the package.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
)

// metadataMagic is the 4-byte prefix of every Substrate runtime metadata
// blob ("meta", little-endian u32 0x6174656d), immediately followed by
// the one-byte metadata version inside the encoded RuntimeMetadata enum.
var metadataMagic = [4]byte{0x6d, 0x65, 0x74, 0x61}

// networkValidatorPalletName must match the pallet's identifier in
// construct_runtime! exactly ("NetworkValidator"), the same convention
// networkValidatorStorageKey relies on for storage reads.
const networkValidatorPalletName = "NetworkValidator"

// The pallet constants this reader is asked for.
const (
	roundLengthConstantName = "RoundLength"
	minQuorumConstantName   = "MinQuorum"
)

// supportedMetadataVersions, highest first: the metadata versions this
// reader can walk. v14, v15 and v16 differ in the fields they carry
// (see the file header) and the skip functions below are version-aware
// for exactly those differences. A chain whose supported versions are
// none of these -- a future v17+, say -- is a parse failure here, not a
// guess: the daemon falls back to its documented default instead.
var supportedMetadataVersions = []uint32{16, 15, 14}

// metadataPrimitiveWidths maps the TypeDefPrimitive sub-enum indices
// (scale-info's TypeDefPrimitive, in declaration order) to the SCALE
// width of each integer primitive; 0 means "not an integer" (bool,
// char, str). Only integer widths matter: RoundLength is a u64 constant,
// and a constant whose type is not a fixed-width integer cannot be
// decoded here.
var metadataPrimitiveWidths = map[byte]int{
	0:  0,  // bool
	1:  0,  // char
	2:  0,  // str
	3:  1,  // u8
	4:  2,  // u16
	5:  4,  // u32
	6:  8,  // u64
	7:  16, // u128
	8:  32, // u256
	9:  1,  // i8
	10: 2,  // i16
	11: 4,  // i32
	12: 8,  // i64
	13: 16, // i128
	14: 32, // i256
}

// NetworkValidatorRoundLength reads pallet-network-validator's RoundLength
// runtime constant (ADR-047 §1, issue #240) from the chain's metadata and
// returns it. It fails -- loudly -- on anything unexpected: an RPC error,
// a chain supporting none of the metadata versions this reader parses, a
// chain predating the constant (no NetworkValidator pallet constants), a
// non-integer or wrongly-sized constant value, or a zero length (the
// pallet itself fails closed on RoundLength == 0, so a daemon honoring it
// would submit evidence the chain rejects for every round). Callers that
// must keep running against pre-upgrade chains handle the failure with a
// documented fallback -- see internal/networkvalidator.ResolveRoundLength;
// nothing here should silently substitute a value.
func (c *RPCClient) NetworkValidatorRoundLength(ctx context.Context) (uint64, error) {
	length, err := c.networkValidatorConstant(ctx, roundLengthConstantName)
	if err != nil {
		return 0, err
	}
	if length == 0 {
		return 0, errors.New("runtime's RoundLength constant is zero -- the pallet rejects every round-bound extrinsic with it, so a daemon must not adopt this value")
	}
	return length, nil
}

// NetworkValidatorQuorum reads pallet-network-validator's MinQuorum runtime
// constant: how many submissions close_round needs. The daemon uses it to
// decide whether a close is worth calling at all, so it follows the chain
// rather than a copy. It fails like NetworkValidatorRoundLength, and also on
// a zero or oversized value.
func (c *RPCClient) NetworkValidatorQuorum(ctx context.Context) (uint32, error) {
	quorum, err := c.networkValidatorConstant(ctx, minQuorumConstantName)
	if err != nil {
		return 0, err
	}
	if quorum == 0 || quorum > math.MaxUint32 {
		return 0, fmt.Errorf("runtime's MinQuorum constant is %d, not a usable quorum", quorum)
	}
	return uint32(quorum), nil
}

// networkValidatorConstant reads one integer constant of the NetworkValidator
// pallet from the chain's metadata.
func (c *RPCClient) networkValidatorConstant(ctx context.Context, name string) (uint64, error) {
	return c.IntegerConstant(ctx, networkValidatorPalletName, name)
}

// IntegerConstant reads one integer constant of a pallet from the chain's
// metadata.
func (c *RPCClient) IntegerConstant(ctx context.Context, pallet, name string) (uint64, error) {
	versions, err := c.metadataVersions(ctx)
	if err != nil {
		return 0, fmt.Errorf("read runtime metadata versions: %w", err)
	}
	version, ok := pickSupportedMetadataVersion(versions)
	if !ok {
		return 0, fmt.Errorf("chain supports metadata versions %v, none of which this client can parse (supported: %v)", versions, supportedMetadataVersions)
	}
	blob, err := c.metadataAtVersion(ctx, version)
	if err != nil {
		return 0, fmt.Errorf("read runtime metadata v%d: %w", version, err)
	}
	value, err := constantFromMetadata(blob, version, pallet, name)
	if err != nil {
		return 0, fmt.Errorf("extract %s.%s from metadata v%d: %w", pallet, name, version, err)
	}
	return value, nil
}

// metadataVersions asks the runtime which metadata versions it supports
// (`Metadata_metadata_versions`, returning a SCALE Vec<u32>).
func (c *RPCClient) metadataVersions(ctx context.Context) ([]uint32, error) {
	out, err := c.stateCall(ctx, "Metadata_metadata_versions", nil)
	if err != nil {
		return nil, err
	}
	r := &metadataReader{data: out}
	count, err := r.compactU32()
	if err != nil {
		return nil, fmt.Errorf("decode metadata version count: %w", err)
	}
	if count > 64 {
		return nil, fmt.Errorf("implausible metadata version count %d", count)
	}
	versions := make([]uint32, 0, count)
	for i := uint32(0); i < count; i++ {
		version, err := r.u32()
		if err != nil {
			return nil, fmt.Errorf("decode metadata version %d: %w", i, err)
		}
		versions = append(versions, version)
	}
	return versions, nil
}

// pickSupportedMetadataVersion returns the highest version both sides
// support: the chain's list, filtered to what this reader parses, takes
// the maximum.
func pickSupportedMetadataVersion(versions []uint32) (uint32, bool) {
	best := uint32(0)
	found := false
	for _, candidate := range supportedMetadataVersions {
		for _, offered := range versions {
			if offered == candidate && candidate > best {
				best = candidate
				found = true
			}
		}
	}
	return best, found
}

// metadataAtVersion fetches one version's metadata blob
// (`Metadata_metadata_at_version`, returning
// `Option<OpaqueMetadata>` -- None when the runtime does not support the
// version) and returns the payload after the magic/version prefix, having
// verified the prefix names the requested version.
func (c *RPCClient) metadataAtVersion(ctx context.Context, version uint32) ([]byte, error) {
	input := make([]byte, 4)
	binary.LittleEndian.PutUint32(input, version)
	out, err := c.stateCall(ctx, "Metadata_metadata_at_version", input)
	if err != nil {
		return nil, err
	}
	r := &metadataReader{data: out}
	present, err := r.option()
	if err != nil {
		return nil, fmt.Errorf("decode metadata option: %w", err)
	}
	if !present {
		return nil, fmt.Errorf("runtime returned no metadata for v%d despite advertising it", version)
	}
	inner, err := r.byteSlice()
	if err != nil {
		return nil, fmt.Errorf("decode opaque metadata: %w", err)
	}
	ir := &metadataReader{data: inner}
	magic, err := ir.exact(4)
	if err != nil {
		return nil, fmt.Errorf("opaque metadata too short for its prefix: %w", err)
	}
	if !bytes.Equal(magic, metadataMagic[:]) {
		return nil, errors.New("opaque metadata does not start with the metadata magic")
	}
	embedded, err := ir.u8()
	if err != nil {
		return nil, fmt.Errorf("opaque metadata has no version byte: %w", err)
	}
	if uint32(embedded) != version {
		return nil, fmt.Errorf("opaque metadata is v%d, not the requested v%d", embedded, version)
	}
	// Everything from here on is the version's payload; the version byte
	// itself is implicit in which struct follows. The three layouts are
	// NOT identical (see the file header): the version-aware skip
	// functions below walk v14/v15/v16 respectively.
	return ir.rest(), nil
}

// stateCall invokes a runtime API method with SCALE-encoded input and
// returns the SCALE-encoded output.
func (c *RPCClient) stateCall(ctx context.Context, method string, input []byte) ([]byte, error) {
	var result string
	if err := c.call(ctx, "state_call", []any{method, "0x" + hex.EncodeToString(input)}, &result); err != nil {
		return nil, err
	}
	return decodeHex(result)
}

// roundLengthFromMetadata returns the NetworkValidator pallet's RoundLength
// constant from a metadata payload.
func roundLengthFromMetadata(payload []byte, version uint32) (uint64, error) {
	return constantFromMetadata(payload, version, networkValidatorPalletName, roundLengthConstantName)
}

// constantFromMetadata walks a metadata payload (the bytes after the
// magic/version prefix) of the given metadata version and returns the
// integer constant named constantName of the pallet named pallet.
func constantFromMetadata(payload []byte, version uint32, pallet, constantName string) (uint64, error) {
	r := &metadataReader{data: payload}
	// Types registered while skipping the registry: type id -> SCALE
	// width in bytes, for integer primitives only (0 = non-integer).
	// Constants reference their type by id, so the width of RoundLength's
	// type is only knowable from here.
	primitiveWidths := map[uint32]int{}
	if err := skipPortableRegistry(r, primitiveWidths); err != nil {
		return 0, fmt.Errorf("skip type registry: %w", err)
	}
	palletCount, err := r.compactU32()
	if err != nil {
		return 0, fmt.Errorf("decode pallet count: %w", err)
	}
	for i := uint32(0); i < palletCount; i++ {
		name, err := r.str()
		if err != nil {
			return 0, fmt.Errorf("decode pallet %d name: %w", i, err)
		}
		if name != pallet {
			if err := skipPalletMetadata(r, version); err != nil {
				return 0, fmt.Errorf("skip pallet %q: %w", name, err)
			}
			continue
		}
		return palletConstant(r, primitiveWidths, version, constantName)
	}
	return 0, fmt.Errorf("no pallet named %q in metadata: the chain's runtime predates it", pallet)
}

// palletConstant reads one pallet's remaining metadata
// (storage, calls, event -- all skipped) and extracts one constant from its
// constants list.
func palletConstant(r *metadataReader, primitiveWidths map[uint32]int, version uint32, constantName string) (uint64, error) {
	if err := skipPalletStorageOption(r, version); err != nil {
		return 0, fmt.Errorf("skip the pallet's storage metadata: %w", err)
	}
	// calls: Option<PalletCallMetadata>
	if err := skipPalletCallOption(r, version); err != nil {
		return 0, fmt.Errorf("skip the pallet's calls metadata: %w", err)
	}
	// event: Option<PalletEventMetadata>
	if err := skipPalletEventOption(r, version); err != nil {
		return 0, fmt.Errorf("skip the pallet's event metadata: %w", err)
	}
	constantCount, err := r.compactU32()
	if err != nil {
		return 0, fmt.Errorf("decode the constant count: %w", err)
	}
	for j := uint32(0); j < constantCount; j++ {
		name, err := r.str()
		if err != nil {
			return 0, fmt.Errorf("decode constant %d name: %w", j, err)
		}
		typeID, err := r.compactU32()
		if err != nil {
			return 0, fmt.Errorf("decode constant %q type: %w", name, err)
		}
		value, err := r.byteSlice()
		if err != nil {
			return 0, fmt.Errorf("decode constant %q value: %w", name, err)
		}
		if name != constantName {
			// Not the target: skip its docs (and v16's deprecation info)
			// and keep looking.
			if err := skipConstantTail(r, version); err != nil {
				return 0, fmt.Errorf("skip constant %q tail: %w", name, err)
			}
			continue
		}
		width, ok := primitiveWidths[typeID]
		if !ok || width == 0 {
			return 0, fmt.Errorf("constant %q has type id %d, which is not an integer primitive in the type registry", constantName, typeID)
		}
		if len(value) != width {
			return 0, fmt.Errorf("constant %q value is %d bytes, want %d for its integer type", constantName, len(value), width)
		}
		var length uint64
		for i := len(value) - 1; i >= 0; i-- {
			length = length<<8 | uint64(value[i])
		}
		return length, nil
	}
	return 0, fmt.Errorf("the pallet exposes no %s constant: the chain's runtime predates it", constantName)
}

// metadataReader is a cursor over a SCALE-encoded byte slice. Every read
// is bounds-checked and every decode failure is an error rather than a
// zero value: a malformed or truncated metadata blob must fail the read,
// never yield a plausible-looking wrong RoundLength.
type metadataReader struct {
	data []byte
	pos  int
}

func (r *metadataReader) rest() []byte { return r.data[r.pos:] }

func (r *metadataReader) exact(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.data) {
		return nil, fmt.Errorf("need %d bytes at offset %d, only %d left", n, r.pos, len(r.data)-r.pos)
	}
	out := r.data[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *metadataReader) u8() (byte, error) {
	b, err := r.exact(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *metadataReader) u32() (uint32, error) {
	b, err := r.exact(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *metadataReader) compactU32() (uint32, error) {
	value, size, err := decodeCompactUint(r.data[r.pos:])
	if err != nil {
		return 0, err
	}
	if value > uint64(^uint32(0)) {
		return 0, fmt.Errorf("compact value %d overflows u32", value)
	}
	r.pos += size
	return uint32(value), nil
}

// option reads a SCALE Option's discriminant: 0x00 is None, 0x01 is Some.
func (r *metadataReader) option() (bool, error) {
	b, err := r.u8()
	if err != nil {
		return false, err
	}
	switch b {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("invalid Option discriminant 0x%02x at offset %d", b, r.pos-1)
	}
}

func (r *metadataReader) str() (string, error) {
	length, err := r.compactU32()
	if err != nil {
		return "", fmt.Errorf("decode string length: %w", err)
	}
	if uint64(length) > uint64(len(r.data)-r.pos) {
		return "", fmt.Errorf("string of length %d overruns the buffer", length)
	}
	b, err := r.exact(int(length))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// byteSlice reads a SCALE Vec<u8> (compact length + raw bytes).
func (r *metadataReader) byteSlice() ([]byte, error) {
	length, err := r.compactU32()
	if err != nil {
		return nil, fmt.Errorf("decode byte slice length: %w", err)
	}
	if uint64(length) > uint64(len(r.data)-r.pos) {
		return nil, fmt.Errorf("byte slice of length %d overruns the buffer", length)
	}
	return r.exact(int(length))
}

func skipStringVec(r *metadataReader) error {
	count, err := r.compactU32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < count; i++ {
		if _, err := r.str(); err != nil {
			return err
		}
	}
	return nil
}

func skipStringOption(r *metadataReader) error {
	present, err := r.option()
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	_, err = r.str()
	return err
}

func skipTypeIdOption(r *metadataReader) error {
	present, err := r.option()
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	_, err = r.compactU32()
	return err
}

// skipPortableRegistry walks the whole PortableRegistry, decoding every
// entry far enough to find where the next one starts. Portable types
// reference each other by id (never inline), so skipping one entry never
// requires recursing into another. While walking, integer primitives are
// recorded in primitiveWidths (keyed by the entry's own id) so constant
// values can later be decoded by width.
func skipPortableRegistry(r *metadataReader, primitiveWidths map[uint32]int) error {
	count, err := r.compactU32()
	if err != nil {
		return fmt.Errorf("decode registry entry count: %w", err)
	}
	for i := uint32(0); i < count; i++ {
		id, err := r.compactU32()
		if err != nil {
			return fmt.Errorf("decode registry entry %d id: %w", i, err)
		}
		if err := skipPortableType(r, id, primitiveWidths); err != nil {
			return fmt.Errorf("skip registry entry %d (id %d): %w", i, id, err)
		}
	}
	return nil
}

// skipPortableType skips one `Type<PortableForm>`: path, type_params,
// type_def, docs. The type_def variants are scale-info's TypeDef enum
// (explicit codec indices 0..7). Integer primitives are recorded in
// primitiveWidths under the entry's own id.
func skipPortableType(r *metadataReader, id uint32, primitiveWidths map[uint32]int) error {
	// path: Path { segments: Vec<String> }
	if err := skipStringVec(r); err != nil {
		return fmt.Errorf("skip path: %w", err)
	}
	// type_params: Vec<TypeParameter { name: String, ty: Option<TypeId> }>
	paramCount, err := r.compactU32()
	if err != nil {
		return fmt.Errorf("decode type parameter count: %w", err)
	}
	for i := uint32(0); i < paramCount; i++ {
		if _, err := r.str(); err != nil {
			return fmt.Errorf("skip type parameter %d name: %w", i, err)
		}
		if err := skipTypeIdOption(r); err != nil {
			return fmt.Errorf("skip type parameter %d type: %w", i, err)
		}
	}
	// type_def: TypeDef
	tag, err := r.u8()
	if err != nil {
		return fmt.Errorf("decode type def tag: %w", err)
	}
	switch tag {
	case 0: // Composite { fields: Vec<Field> }
		fieldCount, err := r.compactU32()
		if err != nil {
			return fmt.Errorf("decode field count: %w", err)
		}
		for i := uint32(0); i < fieldCount; i++ {
			if err := skipField(r); err != nil {
				return fmt.Errorf("skip field %d: %w", i, err)
			}
		}
	case 1: // Variant { variants: Vec<Variant> }
		variantCount, err := r.compactU32()
		if err != nil {
			return fmt.Errorf("decode variant count: %w", err)
		}
		for i := uint32(0); i < variantCount; i++ {
			if _, err := r.str(); err != nil {
				return fmt.Errorf("skip variant %d name: %w", i, err)
			}
			fieldCount, err := r.compactU32()
			if err != nil {
				return fmt.Errorf("decode variant %d field count: %w", i, err)
			}
			for j := uint32(0); j < fieldCount; j++ {
				if err := skipField(r); err != nil {
					return fmt.Errorf("skip variant %d field %d: %w", i, j, err)
				}
			}
			if _, err := r.u8(); err != nil { // Variant.index
				return fmt.Errorf("skip variant %d index: %w", i, err)
			}
			if err := skipStringVec(r); err != nil {
				return fmt.Errorf("skip variant %d docs: %w", i, err)
			}
		}
	case 2: // Sequence { type_param: TypeId }
		if _, err := r.compactU32(); err != nil {
			return fmt.Errorf("skip sequence type: %w", err)
		}
	case 3: // Array { len: u32, type_param: TypeId }
		if _, err := r.u32(); err != nil {
			return fmt.Errorf("skip array length: %w", err)
		}
		if _, err := r.compactU32(); err != nil {
			return fmt.Errorf("skip array element type: %w", err)
		}
	case 4: // Tuple { fields: Vec<TypeId> }
		fieldCount, err := r.compactU32()
		if err != nil {
			return fmt.Errorf("decode tuple field count: %w", err)
		}
		for i := uint32(0); i < fieldCount; i++ {
			if _, err := r.compactU32(); err != nil {
				return fmt.Errorf("skip tuple field %d: %w", i, err)
			}
		}
	case 5: // Primitive: one sub-tag byte, no payload.
		primitive, err := r.u8()
		if err != nil {
			return fmt.Errorf("decode primitive tag: %w", err)
		}
		if width, known := metadataPrimitiveWidths[primitive]; known {
			primitiveWidths[id] = width
		}
	case 6: // Compact { type_param: TypeId }
		if _, err := r.compactU32(); err != nil {
			return fmt.Errorf("skip compact type: %w", err)
		}
	case 7: // BitSequence { bit_store_type, bit_order_type }
		if _, err := r.compactU32(); err != nil {
			return fmt.Errorf("skip bit sequence store type: %w", err)
		}
		if _, err := r.compactU32(); err != nil {
			return fmt.Errorf("skip bit sequence order type: %w", err)
		}
	default:
		return fmt.Errorf("unknown type def tag %d", tag)
	}
	// docs: Vec<String>
	if err := skipStringVec(r); err != nil {
		return fmt.Errorf("skip type docs: %w", err)
	}
	return nil
}

// skipField skips one composite/variant Field:
// { name: Option<String>, ty: TypeId, type_name: Option<String>, docs: Vec<String> }.
func skipField(r *metadataReader) error {
	if err := skipStringOption(r); err != nil {
		return fmt.Errorf("skip field name: %w", err)
	}
	if _, err := r.compactU32(); err != nil {
		return fmt.Errorf("skip field type: %w", err)
	}
	if err := skipStringOption(r); err != nil {
		return fmt.Errorf("skip field type name: %w", err)
	}
	if err := skipStringVec(r); err != nil {
		return fmt.Errorf("skip field docs: %w", err)
	}
	return nil
}

// skipPalletMetadata skips every field of a non-target pallet, in
// PalletMetadata's encoded order for the given metadata version:
// name (already read by the caller), storage, calls, event, constants,
// error -- then, version-specifically: v14 stops at `index`; v15 adds
// `docs` after it; v16 adds `associated_types` + `view_functions`
// before `index`, and `docs` + `deprecation_info` after it.
// (frame-metadata 23.0.1: v14.rs's PalletMetadata, v15.rs's
// PalletMetadata, v16.rs's PalletMetadata.)
func skipPalletMetadata(r *metadataReader, version uint32) error {
	if err := skipPalletStorageOption(r, version); err != nil {
		return fmt.Errorf("skip storage: %w", err)
	}
	if err := skipPalletCallOption(r, version); err != nil {
		return fmt.Errorf("skip calls: %w", err)
	}
	if err := skipPalletEventOption(r, version); err != nil {
		return fmt.Errorf("skip event: %w", err)
	}
	if err := skipConstants(r, version); err != nil {
		return fmt.Errorf("skip constants: %w", err)
	}
	if err := skipPalletErrorOption(r, version); err != nil {
		return fmt.Errorf("skip error: %w", err)
	}
	if version >= 16 {
		// v16: associated_types: Vec<PalletAssociatedTypeMetadata> and
		// view_functions: Vec<PalletViewFunctionMetadata>, both before
		// the pallet index.
		if err := skipPalletAssociatedTypes(r); err != nil {
			return fmt.Errorf("skip associated types: %w", err)
		}
		if err := skipPalletViewFunctions(r); err != nil {
			return fmt.Errorf("skip view functions: %w", err)
		}
	}
	if _, err := r.u8(); err != nil { // index (all versions)
		return fmt.Errorf("skip pallet index: %w", err)
	}
	if version >= 15 {
		// v15/v16: docs: Vec<String> after the index.
		if err := skipStringVec(r); err != nil {
			return fmt.Errorf("skip pallet docs: %w", err)
		}
	}
	if version >= 16 {
		// v16: deprecation_info: ItemDeprecationInfo, last.
		if err := skipItemDeprecationInfo(r); err != nil {
			return fmt.Errorf("skip pallet deprecation info: %w", err)
		}
	}
	return nil
}

// skipConstants skips a pallet's constants list. PalletConstantMetadata
// is {name, ty, value, docs} in v14/v15 and adds a trailing
// deprecation_info: ItemDeprecationInfo in v16.
func skipConstants(r *metadataReader, version uint32) error {
	constantCount, err := r.compactU32()
	if err != nil {
		return fmt.Errorf("decode constant count: %w", err)
	}
	for i := uint32(0); i < constantCount; i++ {
		if _, err := r.str(); err != nil { // name
			return fmt.Errorf("skip constant %d name: %w", i, err)
		}
		if _, err := r.compactU32(); err != nil { // ty
			return fmt.Errorf("skip constant %d type: %w", i, err)
		}
		if _, err := r.byteSlice(); err != nil { // value
			return fmt.Errorf("skip constant %d value: %w", i, err)
		}
		if err := skipConstantTail(r, version); err != nil {
			return fmt.Errorf("skip constant %d tail: %w", i, err)
		}
	}
	return nil
}

// skipConstantTail skips what follows a constant's value: docs in every
// version, plus v16's deprecation_info.
func skipConstantTail(r *metadataReader, version uint32) error {
	if err := skipStringVec(r); err != nil { // docs
		return err
	}
	if version >= 16 {
		return skipItemDeprecationInfo(r)
	}
	return nil
}

// skipPalletCallOption skips an Option<PalletCallMetadata>: v14/v15
// carry just the call enum's type id; v16 adds an
// EnumDeprecationInfo after it.
func skipPalletCallOption(r *metadataReader, version uint32) error {
	return skipTyOptionWithV16Deprecation(r, version, "calls")
}

// skipPalletEventOption skips an Option<PalletEventMetadata> -- same
// shape rule as skipPalletCallOption.
func skipPalletEventOption(r *metadataReader, version uint32) error {
	return skipTyOptionWithV16Deprecation(r, version, "event")
}

// skipPalletErrorOption skips an Option<PalletErrorMetadata> -- same
// shape rule as skipPalletCallOption.
func skipPalletErrorOption(r *metadataReader, version uint32) error {
	return skipTyOptionWithV16Deprecation(r, version, "error")
}

func skipTyOptionWithV16Deprecation(r *metadataReader, version uint32, what string) error {
	present, err := r.option()
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	if _, err := r.compactU32(); err != nil { // ty: TypeId
		return fmt.Errorf("skip %s type: %w", what, err)
	}
	if version >= 16 {
		if err := skipEnumDeprecationInfo(r); err != nil {
			return fmt.Errorf("skip %s deprecation info: %w", what, err)
		}
	}
	return nil
}

// skipPalletAssociatedTypes skips v16's Vec<PalletAssociatedTypeMetadata>:
// each entry is {name: String, ty: TypeId, docs: Vec<String>}.
func skipPalletAssociatedTypes(r *metadataReader) error {
	count, err := r.compactU32()
	if err != nil {
		return fmt.Errorf("decode associated type count: %w", err)
	}
	for i := uint32(0); i < count; i++ {
		if _, err := r.str(); err != nil { // name
			return fmt.Errorf("skip associated type %d name: %w", i, err)
		}
		if _, err := r.compactU32(); err != nil { // ty
			return fmt.Errorf("skip associated type %d type: %w", i, err)
		}
		if err := skipStringVec(r); err != nil { // docs
			return fmt.Errorf("skip associated type %d docs: %w", i, err)
		}
	}
	return nil
}

// skipPalletViewFunctions skips v16's Vec<PalletViewFunctionMetadata>:
// each entry is {id: [u8; 32], name: String, inputs:
// Vec<{name: String, ty: TypeId}>, output: TypeId, docs: Vec<String>,
// deprecation_info: ItemDeprecationInfo}.
func skipPalletViewFunctions(r *metadataReader) error {
	count, err := r.compactU32()
	if err != nil {
		return fmt.Errorf("decode view function count: %w", err)
	}
	for i := uint32(0); i < count; i++ {
		if _, err := r.exact(32); err != nil { // id
			return fmt.Errorf("skip view function %d id: %w", i, err)
		}
		if _, err := r.str(); err != nil { // name
			return fmt.Errorf("skip view function %d name: %w", i, err)
		}
		inputCount, err := r.compactU32()
		if err != nil {
			return fmt.Errorf("decode view function %d input count: %w", i, err)
		}
		for j := uint32(0); j < inputCount; j++ {
			if _, err := r.str(); err != nil { // input name
				return fmt.Errorf("skip view function %d input %d name: %w", i, j, err)
			}
			if _, err := r.compactU32(); err != nil { // input type
				return fmt.Errorf("skip view function %d input %d type: %w", i, j, err)
			}
		}
		if _, err := r.compactU32(); err != nil { // output
			return fmt.Errorf("skip view function %d output: %w", i, err)
		}
		if err := skipStringVec(r); err != nil { // docs
			return fmt.Errorf("skip view function %d docs: %w", i, err)
		}
		if err := skipItemDeprecationInfo(r); err != nil {
			return fmt.Errorf("skip view function %d deprecation info: %w", i, err)
		}
	}
	return nil
}

// skipItemDeprecationInfo skips frame-metadata v16's ItemDeprecationInfo
// enum: NotDeprecated (0) and DeprecatedWithoutNote (1) carry no
// payload; Deprecated (2) carries {note: String, since: Option<String>}.
func skipItemDeprecationInfo(r *metadataReader) error {
	tag, err := r.u8()
	if err != nil {
		return err
	}
	switch tag {
	case 0, 1:
		return nil
	case 2:
		if _, err := r.str(); err != nil { // note
			return fmt.Errorf("skip deprecation note: %w", err)
		}
		return skipStringOption(r) // since: Option<String>
	default:
		return fmt.Errorf("unknown item deprecation tag %d", tag)
	}
}

// skipEnumDeprecationInfo skips frame-metadata v16's
// EnumDeprecationInfo: a BTreeMap<u8, VariantDeprecationInfo> -- a
// compact count followed by (variant index, info) pairs.
func skipEnumDeprecationInfo(r *metadataReader) error {
	count, err := r.compactU32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < count; i++ {
		if _, err := r.u8(); err != nil { // variant index key
			return fmt.Errorf("skip deprecated variant %d index: %w", i, err)
		}
		if err := skipVariantDeprecationInfo(r); err != nil {
			return fmt.Errorf("skip deprecated variant %d info: %w", i, err)
		}
	}
	return nil
}

// skipVariantDeprecationInfo skips frame-metadata v16's
// VariantDeprecationInfo enum: DeprecatedWithoutNote (1) and
// Deprecated {note, since} (2). There is deliberately no variant 0 --
// frame-metadata aligns these indices with ItemDeprecationInfo's -- so
// an unknown tag is an error, never a guess.
func skipVariantDeprecationInfo(r *metadataReader) error {
	tag, err := r.u8()
	if err != nil {
		return err
	}
	switch tag {
	case 1:
		return nil
	case 2:
		if _, err := r.str(); err != nil { // note
			return fmt.Errorf("skip variant deprecation note: %w", err)
		}
		return skipStringOption(r) // since: Option<String>
	default:
		return fmt.Errorf("unknown variant deprecation tag %d", tag)
	}
}

// skipPalletStorageOption skips an Option<PalletStorageMetadata>:
// { prefix: String, entries: Vec<StorageEntryMetadata> }, where each
// entry is { name: String, modifier: u8, ty: StorageEntryType,
// default: Vec<u8>, docs: Vec<String> } and StorageEntryType is
// Plain(TypeId) | Map { hashers: Vec<u8>, key: TypeId, value: TypeId }.
// v16's StorageEntryMetadata adds a trailing deprecation_info:
// ItemDeprecationInfo after docs (v16.rs's StorageEntryMetadata).
func skipPalletStorageOption(r *metadataReader, version uint32) error {
	present, err := r.option()
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	if _, err := r.str(); err != nil { // prefix
		return fmt.Errorf("skip storage prefix: %w", err)
	}
	entryCount, err := r.compactU32()
	if err != nil {
		return fmt.Errorf("decode storage entry count: %w", err)
	}
	for i := uint32(0); i < entryCount; i++ {
		if _, err := r.str(); err != nil { // name
			return fmt.Errorf("skip storage entry %d name: %w", i, err)
		}
		if _, err := r.u8(); err != nil { // modifier
			return fmt.Errorf("skip storage entry %d modifier: %w", i, err)
		}
		tyTag, err := r.u8()
		if err != nil {
			return fmt.Errorf("decode storage entry %d type tag: %w", i, err)
		}
		switch tyTag {
		case 0: // Plain(TypeId)
			if _, err := r.compactU32(); err != nil {
				return fmt.Errorf("skip storage entry %d plain type: %w", i, err)
			}
		case 1: // Map { hashers, key, value }
			hasherCount, err := r.compactU32()
			if err != nil {
				return fmt.Errorf("decode storage entry %d hasher count: %w", i, err)
			}
			for j := uint32(0); j < hasherCount; j++ {
				if _, err := r.u8(); err != nil { // StorageHasher: one byte, no payload
					return fmt.Errorf("skip storage entry %d hasher %d: %w", i, j, err)
				}
			}
			if _, err := r.compactU32(); err != nil { // key
				return fmt.Errorf("skip storage entry %d key type: %w", i, err)
			}
			if _, err := r.compactU32(); err != nil { // value
				return fmt.Errorf("skip storage entry %d value type: %w", i, err)
			}
		default:
			return fmt.Errorf("unknown storage entry type tag %d in entry %d", tyTag, i)
		}
		if _, err := r.byteSlice(); err != nil { // default
			return fmt.Errorf("skip storage entry %d default: %w", i, err)
		}
		if err := skipStringVec(r); err != nil { // docs
			return fmt.Errorf("skip storage entry %d docs: %w", i, err)
		}
		if version >= 16 {
			if err := skipItemDeprecationInfo(r); err != nil {
				return fmt.Errorf("skip storage entry %d deprecation info: %w", i, err)
			}
		}
	}
	return nil
}
