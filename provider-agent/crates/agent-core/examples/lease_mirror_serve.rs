//! Local check for ADR-077 (not part of the Agent): serves one tenant's blobs
//! through the lease mirror, plus a second tenant's live lease that has no
//! records. The blobs stand in for the fetch path: each file in BLOB_DIR is
//! named `sha256_<hex>` and was verified by its digest before it went there.
//!
//! Usage: lease_mirror_serve <blob_dir> <port> <manifest sha256:digest>
//! Prints `A <lease name>` and `B <lease name>` and serves until Ctrl-C, then
//! releases both leases and prints the references the caller must remove.

use agent_core::lease_layers::{Digest, LeaseKey, LeaseLayers};
use agent_core::lease_mirror::{serve, BlobStore, ListenerConfig};
use agent_core::TenantAccount;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

struct Dir(PathBuf);

impl BlobStore for Dir {
    fn open_blob(&self, digest: &Digest) -> Option<agent_core::lease_mirror::BlobHandle> {
        let path = self.0.join(digest.as_str().replace(':', "_"));
        agent_core::lease_mirror::open_plain_blob(&path)
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let [_, dir, port, manifest] = args.as_slice() else {
        return Err("usage: lease_mirror_serve <blob_dir> <port> <manifest digest>".into());
    };
    let dir = PathBuf::from(dir);
    let manifest = Digest::parse(manifest).map_err(|_| "bad manifest digest")?;
    let key_a = LeaseKey {
        tenant: TenantAccount::from_committed_lease([0xaa; 32]),
        lease: 1,
    };
    let key_b = LeaseKey {
        tenant: TenantAccount::from_committed_lease([0xbb; 32]),
        lease: 1,
    };

    let mut leases = LeaseLayers::new();
    let name_a = leases.open_lease(key_a);
    let name_b = leases.open_lease(key_b);
    let manifest_bytes = std::fs::read(dir.join(manifest.as_str().replace(':', "_")))?;
    for entry in std::fs::read_dir(&dir)? {
        let file = entry?.path();
        let hex = file
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("sha256_"))
            .ok_or("bad blob name")?
            .to_owned();
        let digest = Digest::parse(&format!("sha256:{hex}")).map_err(|_| "bad blob name")?;
        leases
            .record_opened(key_a, &digest)
            .map_err(|e| format!("record: {e:?}"))?;
    }
    leases
        .accept_manifest(key_a, &manifest, &manifest_bytes)
        .map_err(|e| format!("accept: {e:?}"))?;

    println!("A {}", name_a.as_hex());
    println!("B {}", name_b.as_hex());
    let leases = Arc::new(RwLock::new(leases));
    let config = ListenerConfig {
        enabled: true,
        bind: format!("127.0.0.1:{port}").parse()?,
        ..ListenerConfig::default()
    };
    let (_addr, server) = serve(
        leases.clone(),
        Arc::new(Dir(dir)) as Arc<dyn BlobStore>,
        config,
        Some(Arc::new(|_, _| agent_core::layer_fetch::LiveRead::Live)),
    )
    .await
    .map_err(|e| format!("serve: {e:?}"))?;

    tokio::signal::ctrl_c().await?;
    server.abort();
    let mut guard = leases.write().map_err(|_| "poisoned")?;
    for (key, label) in [(key_a, "A"), (key_b, "B")] {
        if let Some(name) = guard.release_lease(key) {
            println!("released {label} {}", name.as_hex());
        }
    }
    Ok(())
}
