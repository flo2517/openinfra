//! Turns `config.storage` into a running storage node (ADR-068 §2), and takes
//! its quota out of the storage capacity the Agent advertises.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use agent_chain::codec::{Lease, LeaseState};
use agent_chain::verifier::{ChainVerifier, LagStatus};
use agent_core::{
    identity::{Ed25519IdentityManager, IdentityManager},
    AgentConfig, StorageSettings,
};
use agent_inventory::{InventoryManager, SystemResources};
use agent_storage::{
    attend::Responder,
    commitments::Records,
    lease::{Leases, Replaced, Seen, Signer, MAX_REPLACED_KEYS, REPLACED_KEY_BLOCKS},
    server::{serve, tls_config},
    service::{Service, Timeouts},
    store::{held_bytes, Limits, Store, TenantKey},
    MAX_BLOB_BYTES, MIN_BLOB_BYTES,
};
use anyhow::{bail, Context, Result};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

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

/// The Agent's chain source, as the storage node checks a grant's lease and
/// the keys that sign for a listed account.
struct ChainLeases(Arc<dyn ChainVerifier>);

/// How many times a read is redone when the finalized head moved under it.
const HEAD_TRIES: usize = 3;
const HEAD_MOVED: &str = "the finalized head kept moving while the chain was read";

/// The verified finalized head, as its number and hash.
async fn head(chain: &dyn ChainVerifier) -> Result<(u64, [u8; 32]), String> {
    let head = chain
        .finalized_head()
        .await
        .map_err(|error| error.to_string())?;
    Ok((head.number, head.hash))
}

/// What signs for `account`, as of the block `finalized`.
async fn signer(
    chain: &dyn ChainVerifier,
    account: &[u8; 32],
    finalized: u64,
) -> Result<Signer, String> {
    let key = agent_chain::rotation::present_key(chain, account)
        .await
        .map_err(|error| error.to_string())?;
    let retired = agent_chain::rotation::is_retired(chain, account)
        .await
        .map_err(|error| error.to_string())?;
    let replaced = agent_chain::rotation::replaced_keys(
        chain,
        account,
        finalized,
        REPLACED_KEY_BLOCKS,
        MAX_REPLACED_KEYS,
    )
    .await
    .map_err(|error| error.to_string())?;
    Ok(Signer {
        key,
        retired,
        replaced: replaced
            .into_iter()
            .map(|past| Replaced {
                key: past.key,
                at: past.replaced_at,
            })
            .collect(),
    })
}

#[tonic::async_trait]
impl Leases for ChainLeases {
    async fn running_provider(
        &self,
        genesis: &[u8; 32],
        id: u64,
    ) -> Result<Option<[u8; 32]>, String> {
        let chain = &self.0;
        // The runtime this build reads, and a finalized view that is not stale.
        chain.readiness().await.map_err(|error| error.to_string())?;
        let own = chain
            .signing_genesis_hash()
            .await
            .map_err(|error| error.to_string())?;
        if own != *genesis {
            return Ok(None);
        }
        let lease = chain
            .read_lease(id)
            .await
            .map_err(|error| error.to_string())?;
        let heads = chain
            .lag_status()
            .await
            .map_err(|error| error.to_string())?;
        match running_provider(lease.as_ref(), &heads) {
            // The reader presents the key that acts for the provider now, which
            // is not its account once it has rotated (ADR-049 Amendment 6).
            Some(account) => agent_chain::rotation::present_key(chain.as_ref(), &account)
                .await
                .map(Some)
                .map_err(|error| error.to_string()),
            None => Ok(None),
        }
    }

    async fn observed_lease(&self, genesis: &[u8; 32], id: u64) -> Result<Option<Seen>, String> {
        let chain = &self.0;
        chain.readiness().await.map_err(|error| error.to_string())?;
        let own = chain
            .signing_genesis_hash()
            .await
            .map_err(|error| error.to_string())?;
        if own != *genesis {
            return Ok(None);
        }
        // The lease and the keys that sign under it are one finalized head's.
        for _ in 0..HEAD_TRIES {
            let before = head(chain.as_ref()).await?;
            let lease = chain
                .read_lease(id)
                .await
                .map_err(|error| error.to_string())?;
            let (provider_key, consumer) = match &lease {
                Some(lease) => (
                    Some(
                        agent_chain::rotation::present_key(chain.as_ref(), &lease.provider)
                            .await
                            .map_err(|error| error.to_string())?,
                    ),
                    Some((
                        lease.consumer,
                        signer(chain.as_ref(), &lease.consumer, before.0).await?,
                    )),
                ),
                None => (None, None),
            };
            if head(chain.as_ref()).await? == before {
                return Ok(Some(Seen {
                    lease: lease.map(|lease| (lease.provider, u64::from(lease.end))),
                    provider_key,
                    consumer,
                    finalized: before.0,
                }));
            }
        }
        Err(HEAD_MOVED.to_owned())
    }

    async fn identity_of(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, String> {
        let chain = &self.0;
        chain.readiness().await.map_err(|error| error.to_string())?;
        agent_chain::rotation::identity_of(chain.as_ref(), key)
            .await
            .map_err(|error| error.to_string())
    }

    async fn signs_for_itself(&self, key: &[u8; 32]) -> Result<bool, String> {
        let chain = &self.0;
        chain.readiness().await.map_err(|error| error.to_string())?;
        // Neither record is ever taken back, so the two reads need no one head.
        let present = agent_chain::rotation::present_key(chain.as_ref(), key)
            .await
            .map_err(|error| error.to_string())?;
        if present != *key {
            return Ok(false);
        }
        agent_chain::rotation::is_retired(chain.as_ref(), key)
            .await
            .map(|retired| !retired)
            .map_err(|error| error.to_string())
    }

    async fn finalized_height(&self) -> Result<u64, String> {
        let chain = &self.0;
        chain.readiness().await.map_err(|error| error.to_string())?;
        let heads = chain
            .lag_status()
            .await
            .map_err(|error| error.to_string())?;
        Ok(heads.finalized.number)
    }
}

/// The account of the lease's provider, unless the lease is over. Its end is compared with the
/// newest block the source knows of, so that late finality does not lengthen it.
fn running_provider(lease: Option<&Lease>, heads: &LagStatus) -> Option<[u8; 32]> {
    let lease = lease?;
    let newest = heads
        .announced
        .map_or(0, |head| head.number)
        .max(heads.finalized.number);
    let open = matches!(lease.state, LeaseState::Created | LeaseState::Active);
    (open && newest < u64::from(lease.end)).then_some(lease.provider)
}

/// Binds the storage port and serves it in the background. `chain` is what a
/// read grant's lease is checked on; without it no grant is served.
pub(crate) async fn start(
    config: &AgentConfig,
    identity: &Arc<Ed25519IdentityManager>,
    chain: Option<Arc<dyn ChainVerifier>>,
) -> Result<()> {
    let tenant_accounts = crate::storage_challenge::tenant_accounts(&config.storage)?;
    let limits = limits(&config.storage)?;
    let tenants: HashSet<TenantKey> = limits.tenants.keys().copied().collect();
    let mut public_key = [0; 32];
    hex::decode_to_slice(identity.get_public_key().await?, &mut public_key)
        .context("the identity public key")?;
    // Unknown keys get through TLS only if the node reads the chain: a listed
    // account may sign with a key it rotated to, and a tenant with a
    // grant_key_id may grant reads (ADR-068 Amendment 5, point 8).
    let granting = !limits.grant_keys.is_empty();
    if granting && chain.is_none() {
        warn!(
            "storage.tenants lists a grant_key_id but chain.chain_mode is off: \
             no read grant is served, as no lease can be checked"
        );
    }
    let readers = chain.is_some();
    let tls = tls_config(Arc::clone(identity), public_key, tenants, readers)?;
    let path = directory(config);
    let store = Store::open(&path, limits)
        .with_context(|| format!("opening the storage directory {}", path.display()))?;
    // `start` runs once per process; a second store would keep its own count.
    let _ = RUNNING.set(Arc::clone(&store));
    let mut commitments = None;
    if config.storage.challenges {
        match &chain {
            Some(chain) => {
                agent_chain::storage_duty::check_challenge_clock(chain.as_ref()).await?;
                let min_leaves = crate::storage_challenge::minimum_leaves(&config.storage)?;
                // Private validator addresses are dialled only on a test
                // network, as the chain spec says it is one.
                let test_network = agent_chain::configured_chain_spec(&config.chain)?
                    .is_some_and(|spec| spec.development);
                let records = Records::open(&path.join("commitments"), Arc::clone(&store));
                crate::storage_challenge::spawn(
                    Arc::new(
                        Responder::new(
                            Arc::clone(identity),
                            public_key,
                            Arc::clone(&store),
                            test_network,
                        )
                        .keeping(path.join("answers"), config.storage.answers_max_bytes),
                    ),
                    Arc::clone(&records),
                    Arc::clone(chain),
                    Arc::clone(identity) as Arc<dyn IdentityManager>,
                    identity.account().await.context("the provider account")?,
                    tenant_accounts,
                    min_leaves,
                    config.storage.challenge_round_blocks,
                )?;
                commitments = Some(records);
            }
            None => warn!(
                "storage.challenges is on but chain.chain_mode is off: no challenge is answered"
            ),
        }
    }
    let mut service = Service::new(
        store,
        config.storage.max_concurrent_streams,
        Timeouts::default(),
    );
    let writes = config.storage.write_grants && readers;
    if config.storage.write_grants && !writes {
        warn!(
            "storage.write_grants is on but no tenant has a grant_key_id or chain.chain_mode \
             is off: no write grant is taken"
        );
    }
    if let Some(chain) = chain {
        service = service.with_leases(Arc::new(ChainLeases(chain)));
    }
    if let Some(records) = commitments {
        service = service.with_commitments(records);
    }
    if writes {
        // A grant names the node by its account, which a rotation keeps.
        service = service.writing_as(identity.account().await.context("the provider account")?);
    }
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
        grants = readers,
        write_grants = writes,
        "storage node listening (ADR-068: listed tenants and their grants, no payment, no retention promise)"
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
    use agent_chain::verifier::{
        ChainError, ExpectedRuntimeVersion, FinalizedHead, RuntimeVersionInfo,
    };
    use agent_core::StorageTenant;

    fn settings() -> StorageSettings {
        StorageSettings {
            enabled: true,
            quota_bytes: 5 * GB,
            tenants: vec![StorageTenant {
                account: None,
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
        // Nothing is published by default (ADR-068 Amendment 3).
        assert!(config.storage.advertised_address.is_none());
    }

    #[test]
    fn write_grants_are_taken_only_when_the_operator_says_so() {
        assert!(!StorageSettings::default().write_grants);
        let parsed: StorageSettings = serde_yaml::from_str("write_grants: true\n").unwrap();
        assert!(parsed.write_grants);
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
    fn a_lease_runs_until_its_end_block_by_the_newest_block_known() {
        let lease = |state, end| Lease {
            provider: [1; 32],
            consumer: [2; 32],
            resource_hash: [3; 32],
            start: 10,
            end,
            state,
        };
        let head = |number| FinalizedHead {
            hash: [0; 32],
            number,
        };
        let heads = |finalized, announced: Option<u64>| LagStatus {
            finalized: head(finalized),
            announced: announced.map(head),
            finalized_head_stale: None,
        };
        let runs = |state, heads: &LagStatus| {
            running_provider(Some(&lease(state, 100)), heads) == Some([1; 32])
        };
        for state in [LeaseState::Created, LeaseState::Active] {
            assert!(runs(state, &heads(99, Some(99))));
            assert!(!runs(state, &heads(100, Some(100))));
            // Finality is late: the newest block says the lease is over.
            assert!(!runs(state, &heads(90, Some(100))));
            assert!(runs(state, &heads(90, None)));
        }
        for state in [
            LeaseState::Completed,
            LeaseState::Expired,
            LeaseState::Disputed,
        ] {
            assert!(!runs(state, &heads(50, Some(50))));
        }
        assert_eq!(running_provider(None, &heads(50, None)), None);
    }

    /// A finalized chain that holds what it is given.
    struct Chain(std::collections::HashMap<Vec<u8>, Vec<u8>>);

    #[async_trait::async_trait]
    impl ChainVerifier for Chain {
        fn source_name(&self) -> &'static str {
            "test"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            Ok(FinalizedHead {
                hash: [0; 32],
                number: 50,
            })
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            Ok(RuntimeVersionInfo {
                spec_version: 1,
                transaction_version: 1,
            })
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            Ok(LagStatus {
                finalized: self.finalized_head().await?,
                announced: None,
                finalized_head_stale: None,
            })
        }
        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(self.0.get(key).cloned())
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!("the storage node lists nothing")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([9; 32])
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!("the storage node signs nothing")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!("the storage node writes nothing")
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            ExpectedRuntimeVersion {
                spec_version: 1,
                transaction_version: 1,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
    }

    #[tokio::test]
    async fn a_read_grant_is_checked_against_the_present_key_of_the_provider() {
        let lease = Lease {
            provider: [1; 32],
            consumer: [2; 32],
            resource_hash: [3; 32],
            start: 10,
            end: 100,
            state: LeaseState::Active,
        };
        let mut storage = std::collections::HashMap::from([(
            agent_chain::codec::leases_storage_key(7),
            lease.encode(),
        )]);
        let reader = |storage| async move {
            ChainLeases(Arc::new(Chain(storage)))
                .running_provider(&[9; 32], 7)
                .await
                .unwrap()
        };
        // Never rotated: its account is its key.
        assert_eq!(reader(storage.clone()).await, Some([1; 32]));
        storage.insert(
            agent_chain::codec::map_storage_key("Keys", "CurrentKey", &[1; 32]),
            vec![4; 32],
        );
        // Rotated: the new key, and no longer the old one.
        assert_eq!(reader(storage).await, Some([4; 32]));
    }

    #[tokio::test]
    async fn a_tenants_keys_and_the_lease_are_read_together() {
        use agent_chain::codec::map_storage_key;
        use agent_chain::rotation::key_history_storage_key;
        let lease = Lease {
            provider: [1; 32],
            consumer: [2; 32],
            resource_hash: [3; 32],
            start: 10,
            end: 100,
            state: LeaseState::Active,
        };
        // The consumer rotated to 5 at block 40. 6 signed for another account
        // and was replaced.
        let mut past = vec![2; 32];
        past.extend_from_slice(&0u32.to_le_bytes());
        past.extend_from_slice(&40u32.to_le_bytes());
        let storage = std::collections::HashMap::from([
            (agent_chain::codec::leases_storage_key(7), lease.encode()),
            (map_storage_key("Keys", "CurrentKey", &[2; 32]), vec![5; 32]),
            (
                map_storage_key("Keys", "Rotations", &[2; 32]),
                1u32.to_le_bytes().to_vec(),
            ),
            (key_history_storage_key(&[2; 32], 0), past),
            (
                map_storage_key("Keys", "IdentityOfKey", &[5; 32]),
                vec![2; 32],
            ),
            (
                map_storage_key("Keys", "RetiredKeys", &[6; 32]),
                30u32.to_le_bytes().to_vec(),
            ),
        ]);
        let chain = ChainLeases(Arc::new(Chain(storage)));
        let rotated = Signer {
            key: [5; 32],
            retired: false,
            replaced: vec![Replaced {
                key: [2; 32],
                at: 40,
            }],
        };
        assert_eq!(chain.identity_of(&[5; 32]).await.unwrap(), Some([2; 32]));
        assert_eq!(chain.identity_of(&[4; 32]).await.unwrap(), None);
        // 2 rotated, 6 was replaced, 4 neither.
        for (key, own) in [(2, false), (6, false), (4, true)] {
            assert_eq!(
                chain.signs_for_itself(&[key; 32]).await.unwrap(),
                own,
                "key {key}"
            );
        }
        let seen = chain.observed_lease(&[9; 32], 7).await.unwrap().unwrap();
        assert_eq!(seen.lease, Some(([1; 32], 100)));
        assert_eq!(seen.provider_key, Some([1; 32]));
        assert_eq!(seen.consumer, Some(([2; 32], rotated)));
        assert_eq!(seen.finalized, 50);
        let unknown = chain.observed_lease(&[9; 32], 8).await.unwrap().unwrap();
        assert_eq!((unknown.lease, unknown.consumer), (None, None));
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
