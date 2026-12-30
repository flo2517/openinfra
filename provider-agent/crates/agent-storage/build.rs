fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_dir = "../../../protocol/proto";
    let protos = [
        "../../../protocol/proto/openinfra/storage/v1/storage.proto",
        "../../../protocol/proto/openinfra/storage/v1/challenge.proto",
    ];
    for proto in protos {
        println!("cargo:rerun-if-changed={proto}");
    }
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    tonic_build::configure().compile_protos(&protos, &[proto_dir])?;
    Ok(())
}
