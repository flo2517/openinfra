//! Turns `config.storage` into a running storage node (ADR-068 §2), and takes
//! its quota out of the storage capacity the Agent advertises.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use agent_core::{
    identity::{Ed25519IdentityManager, IdentityManager},
    AgentConfig, StorageSettings,
};
use agent_inventory::{InventoryManager, SystemResources};
use agent_storage::{
    server::{serve, tls_config},
    service::{Service, Timeouts},
    store::{held_bytes, Limits, Store, TenantKey},
    MAX_BLOB_BYTES, MIN_BLOB_BYTES,
};
use anyhow::{bail, Context, Result};
use tokio::net::TcpListener;
use tracing::{error, info};

/// The unit of the inventory's storage figures.
const GB: u64 = 1_000_000_000;

/// The node this process runs, once started: it knows what it holds without
/// reading the disk at every heartbeat.
static RUNNING: OnceLock<Arc<Store>> = OnceLock::new();

pub(crate) fn directory(config: &AgentConfig) -> PathBuf {
    config.storage.path.clone().unwrap_or_else(|| {
        // Beside the state directory, which belongs to the embedded database.
        let mut name = config.executor.state_path.clone().into_os_string();
        name.push("-storage");
        PathBuf::from(name)
    })
}

/// The node's limits. Every mistake is an error: a node must not start with a
/// quota or a tenant list other than the one the operator meant.
fn limits(settings: &StorageSettings) -> Result<Limits> {
    if settings.quota_bytes == 0 {
        bail!("storage.quota_bytes must be above 0");
    }
    if settings.max_concurrent_streams == 0 {
        bail!("storage.max_concurrent_streams must be above 0");
    }
    if settings.tenants.is_empty() {
        bail!("storage.tenants is empty: the node would serve nobody");
    }
    let mut tenants = HashMap::new();
    let mut grant_keys = HashMap::new();
    for tenant in &settings.tenants {
        let mut key: TenantKey = [0; 32];
        hex::decode_to_slice(&tenant.public_key, &mut key).with_context(|| {
            format!(
                "storage.tenants: `{}` is not an Ed25519 public key of 64 hex digits",
                tenant.public_key
            )
        })?;
        if tenant.quota_bytes == 0 {
            bail!(
                "storage.tenants: a quota_bytes of 0 for {}",
                tenant.public_key
            );
        }
        if tenants.insert(key, tenant.quota_bytes).is_some() {
            bail!("storage.tenants: {} is listed twice", tenant.public_key);
        }
        if let Some(id) = &tenant.grant_key_id {
            let mut short_id = [0; 32];
            hex::decode_to_slice(id, &mut short_id).with_context(|| {
                format!("storage.tenants: grant_key_id `{id}` is not 64 hex digits")
            })?;
            grant_keys.insert(key, short_id);
        }
    }
    Ok(Limits {
        quota_bytes: settings.quota_bytes,
        min_blob_bytes: MIN_BLOB_BYTES,
        max_blob_bytes: MAX_BLOB_BYTES,
        tenants,
        grant_keys,
    })
}

/// Takes the storage quota out of the advertised figures, so that the same
/// disk is not offered twice: all of it from the total, and the part not yet
/// written from what is available (written blobs already are). Both round
/// against the provider.
fn reserve(resources: &mut SystemResources, quota: u64, held: u64) {
    let total = quota.div_ceil(GB) as i64;
    let unused = quota.saturating_sub(held).div_ceil(GB) as i64;
    resources.total_storage_gb = (resources.total_storage_gb - total).max(0);
    resources.available_storage_gb = (resources.available_storage_gb - unused).max(0);
}

/// The inventory the Agent advertises.
pub(crate) fn host_inventory(
    inventory: &InventoryManager,
    config: &AgentConfig,
) -> Result<SystemResources> {
    let mut resources = inventory.get_inventory(&config.executor.state_path)?;
    if config.storage.enabled {
        let held = match RUNNING.get() {
            Some(store) => store.held_total(),
            None => held_bytes(&directory(config)).context("counting the stored blobs")?,
        };
        reserve(&mut resources, config.storage.quota_bytes, held);
    }
    Ok(resources)
}

/// Binds the storage port and serves it in the background.
pub(crate) async fn start(
    config: &AgentConfig,
    identity: &Arc<Ed25519IdentityManager>,
) -> Result<()> {
    let limits = limits(&config.storage)?;
    let tenants: HashSet<TenantKey> = limits.tenants.keys().copied().collect();
    let mut public_key = [0; 32];
    hex::decode_to_slice(identity.get_public_key().await?, &mut public_key)
        .context("the identity public key")?;
    // Unknown keys get through TLS only if some tenant may grant them a read.
    let readers = !limits.grant_keys.is_empty();
    let tls = tls_config(Arc::clone(identity), public_key, tenants, readers)?;
    let path = directory(config);
    let store = Store::open(&path, limits)
        .with_context(|| format!("opening the storage directory {}", path.display()))?;
    // `start` runs once per process; a second store would keep its own count.
    let _ = RUNNING.set(Arc::clone(&store));
    let service = Service::new(
        store,
        config.storage.max_concurrent_streams,
        Timeouts::default(),
    );
    let listener = TcpListener::bind(&config.storage.listen_address)
        .await
        .with_context(|| {
            format!(
                "binding storage.listen_address {}",
                config.storage.listen_address
            )
        })?;
    info!(
        address = %listener.local_addr()?,
        directory = %path.display(),
        quota_bytes = config.storage.quota_bytes,
        tenants = config.storage.tenants.len(),
        read_grants = readers,
        "storage node listening (ADR-068: listed tenants and their read grants, no payment, no retention promise)"
    );
    tokio::spawn(async move {
        if let Err(error) = serve(listener, tls, service).await {
            error!(%error, "the storage node stopped");
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::StorageTenant;

    fn settings() -> StorageSettings {
        StorageSettings {
            enabled: true,
            quota_bytes: 5 * GB,
            tenants: vec![StorageTenant {
                public_key: "ab".repeat(32),
                quota_bytes: GB,
                grant_key_id: Some("cd".repeat(32)),
            }],
            ..StorageSettings::default()
        }
    }

    #[test]
    fn a_config_without_a_storage_section_leaves_the_node_off() {
        let yaml = serde_yaml::to_string(&AgentConfig::default()).unwrap();
        let without = yaml.split("\nstorage:").next().unwrap();
        let config: AgentConfig = serde_yaml::from_str(without).unwrap();
        assert!(!config.storage.enabled);
    }

    #[test]
    fn a_misspelled_limit_is_an_error() {
        assert!(serde_yaml::from_str::<StorageSettings>("enabled: true\nquota_byte: 5\n").is_err());
    }

    #[test]
    fn limits_are_refused_when_they_cannot_be_what_the_operator_meant() {
        assert_eq!(limits(&settings()).unwrap().tenants.len(), 1);
        assert_eq!(limits(&settings()).unwrap().grant_keys.len(), 1);
        let breakages: [fn(&mut StorageSettings); 7] = [
            |s| s.quota_bytes = 0,
            |s| s.max_concurrent_streams = 0,
            |s| s.tenants.clear(),
            |s| s.tenants[0].public_key = "ab".into(),
            |s| s.tenants[0].quota_bytes = 0,
            |s| s.tenants.push(s.tenants[0].clone()),
            |s| s.tenants[0].grant_key_id = Some("cd".into()),
        ];
        for (index, breakage) in breakages.into_iter().enumerate() {
            let mut broken = settings();
            breakage(&mut broken);
            assert!(limits(&broken).is_err(), "case {index}");
        }
    }

    #[test]
    fn the_quota_is_not_advertised_twice() {
        let mut resources = SystemResources {
            cpu_cores: 1.0,
            total_memory_mb: 1,
            available_memory_mb: 1,
            total_storage_gb: 100,
            available_storage_gb: 40,
            virtualization_capable: false,
            gpu: Default::default(),
        };
        reserve(&mut resources, 10 * GB, 4 * GB);
        assert_eq!(resources.total_storage_gb, 90);
        assert_eq!(resources.available_storage_gb, 34);
        reserve(&mut resources, 200 * GB, 0);
        assert_eq!(resources.total_storage_gb, 0);
        assert_eq!(resources.available_storage_gb, 0);
    }
}
