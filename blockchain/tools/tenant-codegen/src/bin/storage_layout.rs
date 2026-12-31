//! Storage-layout generator for the console's browser decoders (ADR-063 §5, ADR-062 §5).
//!
//! Reads the committed runtime metadata and prints the layout of the storage items
//! the console decodes: pallet-resource-market Offers and Committed, and the lease
//! pallet's Leases. For each it gives the hashers, the value type and every field's
//! rendered type, so a field added, reordered or retyped fails the check. It also
//! prints the constants the console copies (MaxCapabilitiesLen, MaxZoneLen) and the
//! runtime's spec_version, read from the runtime source. CI regenerates it and fails
//! on any difference from sdk/metadata/storage-layout.json, and the console's tests
//! check their decoders against that file.
//!
//! Usage: storage_layout <runtime-metadata.hex> <blockchain/runtime/src/lib.rs>

use frame_metadata::v14::{PalletMetadata, StorageEntryType};
use scale_info::{PortableRegistry, TypeDef};
use tenant_codegen::{load_metadata, render};

/// (pallet, storage item) pairs the console decodes.
const ITEMS: &[(&str, &str)] = &[
    ("ResourceMarket", "Offers"),
    ("ResourceMarket", "Committed"),
    ("Lease", "Leases"),
];
/// (pallet, constant) pairs the console copies from the runtime.
const CONSTANTS: &[(&str, &str)] = &[
    ("ResourceMarket", "MaxCapabilitiesLen"),
    ("ResourceMarket", "MaxZoneLen"),
];

fn main() {
    let mut args = std::env::args().skip(1);
    let metadata_path = args
        .next()
        .expect("usage: storage_layout <metadata.hex> <runtime lib.rs>");
    let runtime_path = args
        .next()
        .expect("usage: storage_layout <metadata.hex> <runtime lib.rs>");
    let metadata = load_metadata(&metadata_path);
    let types = &metadata.types;
    let spec_version = read_spec_version(&runtime_path);

    let mut out = String::from("{\n  \"metadata_version\": 14,\n");
    out.push_str(&format!("  \"runtime_spec_version\": {spec_version},\n"));

    out.push_str("  \"constants\": {\n");
    for (position, (pallet_name, name)) in CONSTANTS.iter().enumerate() {
        let pallet = find_pallet(&metadata.pallets, pallet_name);
        let constant = pallet
            .constants
            .iter()
            .find(|c| c.name == *name)
            .unwrap_or_else(|| panic!("constant {name} is not in {pallet_name}"));
        let value = u32::from_le_bytes(
            constant.value[..4]
                .try_into()
                .expect("constant is a u32 of four bytes"),
        );
        out.push_str(&format!(
            "    \"{pallet_name}.{name}\": {value}{}\n",
            if position + 1 < CONSTANTS.len() {
                ","
            } else {
                ""
            }
        ));
    }
    out.push_str("  },\n");

    out.push_str("  \"storage\": {\n");
    for (position, (pallet_name, item)) in ITEMS.iter().enumerate() {
        out.push_str(&format!(
            "    \"{pallet_name}.{item}\": {}{}\n",
            describe_map(types, find_pallet(&metadata.pallets, pallet_name), item),
            if position + 1 < ITEMS.len() { "," } else { "" }
        ));
    }
    out.push_str("  }\n}\n");
    print!("{out}");
}

fn find_pallet<'a>(
    pallets: &'a [PalletMetadata<scale_info::form::PortableForm>],
    name: &str,
) -> &'a PalletMetadata<scale_info::form::PortableForm> {
    pallets
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("pallet {name} is not in the runtime metadata"))
}

/// One storage map as JSON: its hashers, its value type name, and each field's
/// name and rendered type. The value must be a composite (a struct).
fn describe_map(
    types: &PortableRegistry,
    pallet: &PalletMetadata<scale_info::form::PortableForm>,
    item: &str,
) -> String {
    let storage = pallet
        .storage
        .as_ref()
        .unwrap_or_else(|| panic!("{} has no storage", pallet.name));
    let entry = storage
        .entries
        .iter()
        .find(|e| e.name == item)
        .unwrap_or_else(|| panic!("storage {item} is not in {}", pallet.name));
    let (hashers, value) = match &entry.ty {
        StorageEntryType::Map { hashers, value, .. } => (hashers, value.id),
        StorageEntryType::Plain(_) => panic!("storage {item} must be a map"),
    };
    let TypeDef::Composite(composite) = &types.resolve(value).expect("value type").type_def else {
        panic!("the value of {item} is not a struct");
    };
    let hasher_names: Vec<String> = hashers.iter().map(|h| format!("\"{h:?}\"")).collect();
    let fields: Vec<String> = composite
        .fields
        .iter()
        .map(|f| {
            format!(
                "{{\"name\": \"{}\", \"type\": \"{}\"}}",
                f.name.clone().unwrap_or_default(),
                render(types, f.ty.id)
            )
        })
        .collect();
    format!(
        "{{\"hashers\": [{}], \"value\": \"{}\", \"fields\": [{}]}}",
        hasher_names.join(", "),
        render(types, value),
        fields.join(", ")
    )
}

/// The runtime's spec_version, from the `spec_version: N,` line of its VERSION.
fn read_spec_version(path: &str) -> u32 {
    let source = std::fs::read_to_string(path).expect("read the runtime source");
    let line = source
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("spec_version:"))
        .expect("the runtime source has a spec_version line");
    line.trim_start_matches("spec_version:")
        .trim()
        .trim_end_matches(',')
        .parse()
        .expect("spec_version is a number")
}
