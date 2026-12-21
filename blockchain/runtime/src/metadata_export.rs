//! Exports the runtime's SCALE metadata for the tenant SDK generator
//! (ADR-062 §5). CI runs `dump_runtime_metadata` with
//! OPENINFRA_METADATA_OUT set and compares the written file with the
//! committed sdk/metadata/runtime-metadata.hex, so a runtime change that
//! moves a call index or argument type cannot land without the file moving
//! with it.

use crate::Runtime;

#[test]
fn dump_runtime_metadata() {
    let bytes: Vec<u8> = Runtime::metadata().into();
    // A SCALE-encoded RuntimeMetadataPrefixed begins with the magic "meta".
    assert_eq!(
        &bytes[..4],
        b"meta",
        "runtime metadata lacks the 'meta' magic"
    );
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(path) = std::env::var_os("OPENINFRA_METADATA_OUT") {
        std::fs::write(&path, format!("0x{hex}\n")).expect("write the runtime metadata file");
    }
}
