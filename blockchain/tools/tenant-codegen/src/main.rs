//! Build-time generator for the tenant SDK's call manifest (ADR-062 §5).
//!
//! It reads the runtime's SCALE metadata, as committed in
//! sdk/metadata/runtime-metadata.hex, and prints a JSON manifest of the
//! pallet and call indices and the argument types that the tenant tools
//! encode. Nothing here ships in an SDK, so the SDKs gain no dependency.
//! The manifest is committed too, and CI fails when it differs from the one
//! this tool produces from the committed metadata.

use codec::Decode;
use frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
use scale_info::{PortableRegistry, TypeDef};

/// The pallets the tenant tools encode calls for. A missing pallet is a
/// hard error: a renamed pallet must not silently drop out of the manifest.
const PALLETS: &[&str] = &["Scheduling", "Lease"];

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: tenant-codegen <runtime-metadata.hex>");
    let text = std::fs::read_to_string(&path).expect("read the metadata file");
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
    let types = &metadata.types;

    let mut out = String::from("{\n  \"metadata_version\": 14,\n  \"pallets\": [\n");
    for (pallet_position, wanted) in PALLETS.iter().enumerate() {
        let pallet = metadata
            .pallets
            .iter()
            .find(|p| p.name == *wanted)
            .unwrap_or_else(|| panic!("pallet {wanted} is not in the runtime metadata"));
        let call_type = pallet
            .calls
            .as_ref()
            .unwrap_or_else(|| panic!("pallet {wanted} has no calls"))
            .ty
            .id;
        let TypeDef::Variant(variants) = &types.resolve(call_type).expect("call type").type_def
        else {
            panic!("the call type of {wanted} is not an enum");
        };

        out.push_str(&format!(
            "    {{\n      \"name\": \"{}\",\n      \"index\": {},\n      \"calls\": [\n",
            pallet.name, pallet.index
        ));
        for (call_position, variant) in variants.variants.iter().enumerate() {
            out.push_str(&format!(
                "        {{\"name\": \"{}\", \"index\": {}, \"args\": [",
                variant.name, variant.index
            ));
            for (arg_position, field) in variant.fields.iter().enumerate() {
                let name = field.name.clone().unwrap_or_default();
                out.push_str(&format!(
                    "{{\"name\": \"{}\", \"type\": \"{}\"}}{}",
                    name,
                    render(types, field.ty.id),
                    if arg_position + 1 < variant.fields.len() {
                        ", "
                    } else {
                        ""
                    }
                ));
            }
            out.push_str(&format!(
                "]}}{}\n",
                if call_position + 1 < variants.variants.len() {
                    ","
                } else {
                    ""
                }
            ));
        }
        out.push_str(&format!(
            "      ]\n    }}{}\n",
            if pallet_position + 1 < PALLETS.len() {
                ","
            } else {
                ""
            }
        ));
    }
    out.push_str("  ]\n}\n");
    print!("{out}");
}

/// Renders a type id as a short, stable name: primitives by name, containers
/// by their element, and composites or enums by their last path segment.
fn render(types: &PortableRegistry, id: u32) -> String {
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

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd-length hex");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit"))
        .collect()
}
