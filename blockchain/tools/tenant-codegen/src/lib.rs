//! Shared metadata reading for the tenant-codegen tools (ADR-062 §5): the
//! call-manifest generator (`main.rs`) and the storage-layout check
//! (`bin/storage_layout.rs`) walk the same PortableRegistry the same way.

use codec::Decode;
use frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
use scale_info::{PortableRegistry, TypeDef};

pub fn load_metadata(path: &str) -> frame_metadata::v14::RuntimeMetadataV14 {
    let text = std::fs::read_to_string(path).expect("read the metadata file");
    let hex = text
        .trim()
        .strip_prefix("0x")
        .expect("the metadata file must be 0x-prefixed hex");
    let bytes = decode_hex(hex);
    let prefixed =
        RuntimeMetadataPrefixed::decode(&mut &bytes[..]).expect("decode runtime metadata");
    let RuntimeMetadata::V14(metadata) = prefixed.1 else {
        panic!("unsupported metadata version: the generator reads V14");
    };
    metadata
}

/// Renders a type id as a short, stable name: primitives by name, containers
/// by their element, and composites or enums by their last path segment.
pub fn render(types: &PortableRegistry, id: u32) -> String {
    let ty = types.resolve(id).expect("type id in the registry");
    match &ty.type_def {
        TypeDef::Primitive(p) => format!("{p:?}").to_lowercase(),
        TypeDef::Array(a) => format!("[{}; {}]", render(types, a.type_param.id), a.len),
        TypeDef::Sequence(s) => format!("Vec<{}>", render(types, s.type_param.id)),
        TypeDef::Compact(c) => format!("Compact<{}>", render(types, c.type_param.id)),
        TypeDef::Tuple(t) => {
            let parts: Vec<String> = t.fields.iter().map(|f| render(types, f.id)).collect();
            format!("({})", parts.join(", "))
        }
        TypeDef::BitSequence(_) => "BitVec".to_string(),
        TypeDef::Composite(_) | TypeDef::Variant(_) => ty
            .path
            .segments
            .last()
            .cloned()
            .unwrap_or_else(|| "()".to_string()),
    }
}

pub fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd-length hex");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit"))
        .collect()
}
