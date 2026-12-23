//! Compiles the observation batch contract (protocol/proto/openinfra/observation/v1)
//! and the mesh peer record (protocol/proto/openinfra/mesh/v1, ADR-065) into
//! prost types at build time, as agent-api does for its own protos.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_dir = "../../../protocol/proto";
    let proto = "../../../protocol/proto/openinfra/observation/v1/observation.proto";
    println!("cargo:rerun-if-changed={proto}");
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", protoc);
    tonic_build::configure()
        .build_server(false)
        .build_client(false)
        .compile_protos(&[proto], &[proto_dir])?;
    let mesh = "../../../protocol/proto/openinfra/mesh/v1/mesh.proto";
    println!("cargo:rerun-if-changed={mesh}");
    tonic_build::configure()
        .build_server(false)
        .build_client(false)
        .compile_protos(&[mesh], &[proto_dir])?;
    Ok(())
}
