//! Build-time generator for the tenant SDK's calls (ADR-062 §5).
//!
//! It reads the runtime's SCALE metadata, as committed in
//! sdk/metadata/runtime-metadata.hex, and prints one of two JSON documents:
//!
//! * the call manifest (default): the pallet and call indices and the
//!   argument types of the calls the tenant tools encode;
//! * the type graph (`--types`): the full type of every argument, so a
//!   generator can write the encoders without a hand-written layout.
//!
//! * the runtime version (`--version`): the spec and transaction version, read
//!   from the System pallet's `Version` constant (an encoded RuntimeVersion), so
//!   the SDKs check the chain against the runtime's own declaration.
//!
//! Nothing here ships in an SDK. The committed outputs are checked by CI.

use codec::Decode;
use frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
use scale_info::{PortableRegistry, TypeDef};
use std::collections::BTreeSet;

/// The pallets the tenant tools encode calls for. A missing pallet is a
/// hard error: a renamed pallet must not silently drop out of the output.
const PALLETS: &[&str] = &["Scheduling", "Lease", "Epoch"];

/// The calls the tenant tools encode, for a pallet whose tenant calls are a subset. Any other call of that pallet is
/// left out of the manifest. Epoch: the database's record is created and removed by its tenant (ADR-076 Amendment 1);
/// `advance` (promotion) is not in the tenant vocabulary yet.
const CALL_FILTER: &[(&str, &[&str])] = &[("Epoch", &["create", "remove"])];

fn call_allowed(pallet: &str, call: &str) -> bool {
    match CALL_FILTER.iter().find(|(p, _)| *p == pallet) {
        Some((_, calls)) => calls.contains(&call),
        None => true,
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let first = args
        .next()
        .expect("usage: tenant-codegen [--types|--version] <runtime-metadata.hex>");
    let (mode, path) = match first.as_str() {
        "--types" | "--version" => (
            first.clone(),
            args.next()
                .expect("usage: tenant-codegen --types|--version <runtime-metadata.hex>"),
        ),
        _ => (String::new(), first),
    };
    let metadata = load(&path);
    match mode.as_str() {
        "--types" => print!("{}", type_graph(&metadata)),
        "--version" => print!("{}", runtime_version(&metadata)),
        _ => print!("{}", manifest(&metadata)),
    }
}

fn load(path: &str) -> frame_metadata::v14::RuntimeMetadataV14 {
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

fn manifest(metadata: &frame_metadata::v14::RuntimeMetadataV14) -> String {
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
        let kept: Vec<&_> = variants
            .variants
            .iter()
            .filter(|v| call_allowed(&pallet.name, &v.name))
            .collect();
        for (call_position, variant) in kept.iter().enumerate() {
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
                if call_position + 1 < kept.len() {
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
    out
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

/// One call of a tenant pallet, with its arguments as (name, type id).
struct CallEntry {
    pallet: String,
    pallet_index: u8,
    name: String,
    index: u8,
    args: Vec<(String, u32)>,
}

/// The type graph of the tenant calls' arguments: every call, and every type
/// reachable from an argument, once each, keyed by its registry id.
fn type_graph(metadata: &frame_metadata::v14::RuntimeMetadataV14) -> String {
    let types = &metadata.types;
    let mut calls: Vec<CallEntry> = Vec::new();
    let mut stack: Vec<u32> = Vec::new();
    for wanted in PALLETS {
        let pallet = metadata
            .pallets
            .iter()
            .find(|p| p.name == *wanted)
            .unwrap_or_else(|| panic!("pallet {wanted} is not in the runtime metadata"));
        let call_type = pallet.calls.as_ref().expect("calls").ty.id;
        let TypeDef::Variant(variants) = &types.resolve(call_type).expect("call type").type_def
        else {
            panic!("call type of {wanted} is not an enum");
        };
        for variant in variants
            .variants
            .iter()
            .filter(|v| call_allowed(&pallet.name, &v.name))
        {
            let args: Vec<(String, u32)> = variant
                .fields
                .iter()
                .map(|f| (f.name.clone().unwrap_or_default(), f.ty.id))
                .collect();
            stack.extend(args.iter().map(|(_, id)| *id));
            calls.push(CallEntry {
                pallet: pallet.name.clone(),
                pallet_index: pallet.index,
                name: variant.name.clone(),
                index: variant.index,
                args,
            });
        }
    }

    let mut reachable: BTreeSet<u32> = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !reachable.insert(id) {
            continue;
        }
        match &types.resolve(id).expect("type id").type_def {
            TypeDef::Array(a) => stack.push(a.type_param.id),
            TypeDef::Sequence(s) => stack.push(s.type_param.id),
            TypeDef::Compact(c) => stack.push(c.type_param.id),
            TypeDef::Tuple(t) => stack.extend(t.fields.iter().map(|f| f.id)),
            TypeDef::Composite(c) => stack.extend(c.fields.iter().map(|f| f.ty.id)),
            TypeDef::Variant(v) => {
                for variant in &v.variants {
                    stack.extend(variant.fields.iter().map(|f| f.ty.id));
                }
            }
            TypeDef::Primitive(_) | TypeDef::BitSequence(_) => {}
        }
    }

    let mut out = String::from("{\n  \"metadata_version\": 14,\n  \"calls\": [\n");
    for (i, call) in calls.iter().enumerate() {
        let args = &call.args;
        out.push_str(&format!(
            "    {{\"pallet\": \"{}\", \"pallet_index\": {}, \"name\": \"{}\", \"index\": {}, \"args\": [",
            call.pallet, call.pallet_index, call.name, call.index
        ));
        for (j, (arg, id)) in args.iter().enumerate() {
            out.push_str(&format!(
                "{{\"name\": \"{arg}\", \"type\": {id}}}{}",
                if j + 1 < args.len() { ", " } else { "" }
            ));
        }
        out.push_str(&format!(
            "]}}{}\n",
            if i + 1 < calls.len() { "," } else { "" }
        ));
    }
    out.push_str("  ],\n  \"types\": {\n");
    let ids: Vec<u32> = reachable.iter().copied().collect();
    for (i, id) in ids.iter().enumerate() {
        let body = type_body(types, *id);
        out.push_str(&format!(
            "    \"{id}\": {body}{}\n",
            if i + 1 < ids.len() { "," } else { "" }
        ));
    }
    out.push_str("  }\n}\n");
    out
}

fn fields_json(fields: &[scale_info::Field<scale_info::form::PortableForm>]) -> String {
    let parts: Vec<String> = fields
        .iter()
        .map(|f| {
            format!(
                "{{\"name\": \"{}\", \"type\": {}}}",
                f.name.clone().unwrap_or_default(),
                f.ty.id
            )
        })
        .collect();
    format!("[{}]", parts.join(", "))
}

fn type_body(types: &PortableRegistry, id: u32) -> String {
    let ty = types.resolve(id).expect("type id");
    match &ty.type_def {
        TypeDef::Primitive(p) => format!(
            "{{\"kind\": \"primitive\", \"name\": \"{}\"}}",
            format!("{p:?}").to_lowercase()
        ),
        TypeDef::Array(a) => format!(
            "{{\"kind\": \"array\", \"len\": {}, \"of\": {}}}",
            a.len, a.type_param.id
        ),
        TypeDef::Sequence(s) => format!("{{\"kind\": \"sequence\", \"of\": {}}}", s.type_param.id),
        TypeDef::Compact(c) => format!("{{\"kind\": \"compact\", \"of\": {}}}", c.type_param.id),
        TypeDef::Tuple(t) => {
            let ids: Vec<String> = t.fields.iter().map(|f| f.id.to_string()).collect();
            format!("{{\"kind\": \"tuple\", \"of\": [{}]}}", ids.join(", "))
        }
        TypeDef::Composite(c) => format!(
            "{{\"kind\": \"composite\", \"path\": \"{}\", \"fields\": {}}}",
            ty.path.segments.join("::"),
            fields_json(&c.fields)
        ),
        TypeDef::Variant(v) => {
            let variants: Vec<String> = v
                .variants
                .iter()
                .map(|variant| {
                    format!(
                        "{{\"name\": \"{}\", \"index\": {}, \"fields\": {}}}",
                        variant.name,
                        variant.index,
                        fields_json(&variant.fields)
                    )
                })
                .collect();
            format!(
                "{{\"kind\": \"variant\", \"path\": \"{}\", \"variants\": [{}]}}",
                ty.path.segments.join("::"),
                variants.join(", ")
            )
        }
        TypeDef::BitSequence(_) => "{\"kind\": \"bitseq\"}".to_string(),
    }
}

/// The runtime's declared spec and transaction version, read from the System
/// pallet's `Version` constant. The constant's type is `RuntimeVersion`; its
/// fields are decoded by walking the type registry, so a change in the field
/// layout fails here instead of reading a wrong number.
fn runtime_version(metadata: &frame_metadata::v14::RuntimeMetadataV14) -> String {
    let pallet = metadata
        .pallets
        .iter()
        .find(|p| p.name == "System")
        .expect("pallet System is not in the runtime metadata");
    let constant = pallet
        .constants
        .iter()
        .find(|c| c.name == "Version")
        .expect("System has no Version constant");
    let mut pos = 0usize;
    let value = decode_value(&metadata.types, constant.ty.id, &constant.value, &mut pos)
        .expect("decode the System Version constant");
    assert_eq!(
        pos,
        constant.value.len(),
        "the System Version constant has bytes left over after RuntimeVersion"
    );
    let spec = field_int(&value, "spec_version");
    let tx = field_int(&value, "transaction_version");
    format!(
        "{{\n  \"metadata_version\": 14,\n  \"spec_version\": {spec},\n  \"transaction_version\": {tx}\n}}\n"
    )
}

/// A decoded SCALE value, just enough to read RuntimeVersion.
#[derive(Debug, Clone)]
enum Decoded {
    Int(u128),
    /// A string field: its bytes are read (to keep the position right) but not kept.
    Text,
    Composite(Vec<(Option<String>, Decoded)>),
    /// A sequence or array: its items are read, not kept.
    Seq,
}

fn field_int(value: &Decoded, name: &str) -> u128 {
    let Decoded::Composite(fields) = value else {
        panic!("RuntimeVersion did not decode as a composite");
    };
    fields
        .iter()
        .find(|(field, _)| field.as_deref() == Some(name))
        .and_then(|(_, v)| match v {
            Decoded::Int(n) => Some(*n),
            _ => None,
        })
        .unwrap_or_else(|| panic!("RuntimeVersion has no integer field {name}"))
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], String> {
    if bytes.len() < *pos + n {
        return Err(format!(
            "needs {n} bytes at {pos}, {} left",
            bytes.len() - *pos
        ));
    }
    let out = &bytes[*pos..*pos + n];
    *pos += n;
    Ok(out)
}

fn read_compact(bytes: &[u8], pos: &mut usize) -> Result<u128, String> {
    let first = take(bytes, pos, 1)?[0];
    match first & 0b11 {
        0b00 => Ok(u128::from(first >> 2)),
        0b01 => {
            let rest = take(bytes, pos, 1)?;
            Ok((u128::from(first) | (u128::from(rest[0]) << 8)) >> 2)
        }
        0b10 => {
            let rest = take(bytes, pos, 3)?;
            let v = u128::from(first)
                | (u128::from(rest[0]) << 8)
                | (u128::from(rest[1]) << 16)
                | (u128::from(rest[2]) << 24);
            Ok(v >> 2)
        }
        _ => Err("big-integer compact is not used by RuntimeVersion".to_string()),
    }
}

fn decode_value(
    types: &PortableRegistry,
    id: u32,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<Decoded, String> {
    let ty = types
        .resolve(id)
        .ok_or_else(|| format!("type {id} is not in the registry"))?;
    match &ty.type_def {
        TypeDef::Primitive(p) => {
            let name = format!("{p:?}").to_lowercase();
            match name.as_str() {
                "u8" => Ok(Decoded::Int(u128::from(take(bytes, pos, 1)?[0]))),
                "u16" => Ok(Decoded::Int(u128::from(u16::from_le_bytes(
                    take(bytes, pos, 2)?.try_into().unwrap(),
                )))),
                "u32" => Ok(Decoded::Int(u128::from(u32::from_le_bytes(
                    take(bytes, pos, 4)?.try_into().unwrap(),
                )))),
                "u64" => Ok(Decoded::Int(u128::from(u64::from_le_bytes(
                    take(bytes, pos, 8)?.try_into().unwrap(),
                )))),
                "str" => {
                    let n = read_compact(bytes, pos)? as usize;
                    take(bytes, pos, n)?;
                    Ok(Decoded::Text)
                }
                other => Err(format!("primitive {other} is not used by RuntimeVersion")),
            }
        }
        TypeDef::Composite(c) => {
            let mut fields = Vec::with_capacity(c.fields.len());
            for field in &c.fields {
                let value = decode_value(types, field.ty.id, bytes, pos)?;
                fields.push((field.name.clone(), value));
            }
            Ok(Decoded::Composite(fields))
        }
        TypeDef::Sequence(s) => {
            let n = read_compact(bytes, pos)? as usize;
            for _ in 0..n {
                decode_value(types, s.type_param.id, bytes, pos)?;
            }
            Ok(Decoded::Seq)
        }
        TypeDef::Array(a) => {
            for _ in 0..a.len {
                decode_value(types, a.type_param.id, bytes, pos)?;
            }
            Ok(Decoded::Seq)
        }
        TypeDef::Tuple(t) => {
            let mut fields = Vec::with_capacity(t.fields.len());
            for field in &t.fields {
                fields.push((None, decode_value(types, field.id, bytes, pos)?));
            }
            Ok(Decoded::Composite(fields))
        }
        TypeDef::Compact(_) => Ok(Decoded::Int(read_compact(bytes, pos)?)),
        other => Err(format!("type def {other:?} is not used by RuntimeVersion")),
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd-length hex");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit"))
        .collect()
}

#[cfg(test)]
mod version_tests {
    use super::*;

    /// The committed metadata declares the runtime version that the SDKs pin.
    /// The expected numbers come from the runtime's own `VERSION` declaration,
    /// so a runtime change does not need an edit here.
    #[test]
    fn the_committed_metadata_declares_the_runtime_versions() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
        let source = std::fs::read_to_string(format!("{root}/blockchain/runtime/src/lib.rs"))
            .expect("runtime source");
        let declaration = source
            .split_once("pub const VERSION: RuntimeVersion")
            .expect("VERSION declaration")
            .1;
        let out = runtime_version(&load(&format!("{root}/sdk/metadata/runtime-metadata.hex")));
        for field in ["spec_version", "transaction_version"] {
            let value = declaration
                .split_once(&format!("\n    {field}: "))
                .and_then(|(_, rest)| rest.split_once(','))
                .expect("field in the VERSION declaration")
                .0;
            assert!(out.contains(&format!("\"{field}\": {value}")), "{out}");
        }
    }
}
