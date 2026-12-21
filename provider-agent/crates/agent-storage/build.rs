fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_dir = "../../../protocol/proto";
    let proto = "../../../protocol/proto/openinfra/storage/v1/storage.proto";
    println!("cargo:rerun-if-changed={proto}");
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    tonic_build::configure().compile_protos(&[proto], &[proto_dir])?;
    Ok(())
}
