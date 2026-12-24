//! Writes the shared return vector that the Go tenant client opens in CI (its test
//! `TestOpenReturnOpensTheSharedVector`). The test is ignored by default, so ordinary runs
//! do not write anything. Regenerate with:
//!   OPENINFRA_RETURN_VECTOR_OUT=<path> cargo test -p agent-snapshot --test return_vector -- --ignored

use agent_snapshot::return_record::{seal_manifest, Identity};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore = "writes the shared return vector; run by hand with OPENINFRA_RETURN_VECTOR_OUT set"]
fn write_the_shared_return_vector() {
    let out = std::env::var_os("OPENINFRA_RETURN_VECTOR_OUT")
        .expect("set OPENINFRA_RETURN_VECTOR_OUT to the file to write");
    let dek = [0x11u8; 32];
    let identity = Identity {
        chain_genesis: [0x41; 32],
        lease_id: 4,
        snapshot_id: [0x51; 32],
        order_sequence: 7,
    };
    let manifest: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
    let (sealed, bucket) = seal_manifest(&dek, &identity, &manifest).expect("seal the vector");
    let json = format!(
        "{{\n  \"dek\": \"{}\",\n  \"chain_genesis\": \"{}\",\n  \"lease_id\": {},\n  \"snapshot_id\": \"{}\",\n  \"order_sequence\": {},\n  \"bucket\": {},\n  \"sealed\": \"{}\",\n  \"manifest\": \"{}\"\n}}\n",
        hex(&dek),
        hex(&identity.chain_genesis),
        identity.lease_id,
        hex(&identity.snapshot_id),
        identity.order_sequence,
        bucket,
        hex(&sealed),
        hex(&manifest),
    );
    std::fs::write(out, json).expect("write the vector");
}
