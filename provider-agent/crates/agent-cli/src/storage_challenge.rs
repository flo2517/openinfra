//! The node's side of the storage challenge (ADR-080): in a challenge window
//! it reads its duty from the chain and answers the validators of its
//! committee. Off unless `storage.challenges` is set.
//!
//! What a commitment is made of is read from
//! `<storage directory>/commitments/<tenant account>.json`: the blob ids of the
//! terms the node accepted, `{"blobs": ["<hex>", …]}`. Nothing writes that
//! file yet: offering and accepting a commitment is not built.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_chain::storage_duty::{self, Terms, WINDOW_ROUNDS};
use agent_chain::verifier::ChainVerifier;
use agent_core::StorageSettings;
use agent_storage::attend::{Duty, Held, Responder, Validator};
use agent_storage::challenge::{Entry, Sums};
use agent_storage::merkle;
use agent_storage::store::{Store, TenantKey};
use anyhow::{bail, Context, Result};
use tracing::{info, warn};

/// How often the finalized head is looked at.
const LOOK_EVERY: Duration = Duration::from_secs(3);
/// The most blobs one commitment record may list.
const MAX_BLOBS: usize = 1 << 16;

/// A tenant whose commitments the node answers for.
#[derive(Debug, Clone)]
pub(crate) struct Tenant {
    account: [u8; 32],
    owner: TenantKey,
}

/// The listed tenants that have a chain account, ordered by it.
pub(crate) fn tenant_accounts(settings: &StorageSettings) -> Result<Vec<Tenant>> {
    if settings.challenges && settings.challenge_round_blocks == 0 {
        bail!("storage.challenge_round_blocks must be above 0");
    }
    let hex32 = |value: &str, what: &str| -> Result<[u8; 32]> {
        let mut out = [0; 32];
        hex::decode_to_slice(value, &mut out).with_context(|| {
            format!("storage.tenants: `{value}` is not {what} of 64 hex digits")
        })?;
        Ok(out)
    };
    let mut tenants = Vec::new();
    for tenant in &settings.tenants {
        if let Some(account) = &tenant.account {
            tenants.push(Tenant {
                account: hex32(account, "an account")?,
                owner: hex32(&tenant.public_key, "a public key")?,
            });
        }
    }
    tenants.sort_by_key(|tenant| tenant.account);
    if tenants
        .windows(2)
        .any(|pair| pair[0].account == pair[1].account)
    {
        bail!("storage.tenants: an account is listed twice");
    }
    Ok(tenants)
}

/// The blob tree of a tenant's commitment, which must give the terms the chain
/// holds.
async fn sums(store: &Store, records: &Path, tenant: &Tenant, terms: &Terms) -> Result<Sums> {
    let path = records.join(format!("{}.json", hex::encode(tenant.account)));
    let data = tokio::fs::read(&path)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    let record: serde_json::Value =
        serde_json::from_slice(&data).with_context(|| format!("reading {}", path.display()))?;
    let blobs: Vec<&str> = record["blobs"]
        .as_array()
        .and_then(|blobs| blobs.iter().map(serde_json::Value::as_str).collect())
        .with_context(|| format!("{}: `blobs` is not a list of ids", path.display()))?;
    if blobs.len() > MAX_BLOBS {
        bail!("{} lists more than {MAX_BLOBS} blobs", path.display());
    }
    let mut entries = Vec::with_capacity(blobs.len());
    for blob in blobs {
        let mut id = [0; 32];
        hex::decode_to_slice(blob, &mut id).context("a blob id in a commitment record")?;
        let leaves = store
            .challenge_leaves(&tenant.owner, &id, None)
            .await
            .with_context(|| format!("the committed blob {blob}"))?;
        entries.push(Entry {
            blob_id: id,
            root: merkle::root(&leaves).context("an empty blob")?,
            leaves: leaves.len() as u64,
        });
    }
    let sums = Sums::new(entries).context("a commitment record with no blob, or one twice")?;
    let commitment = sums.commitment();
    if commitment.root != terms.root || commitment.leaves != terms.leaves {
        bail!(
            "{} does not give the commitment the chain holds",
            path.display()
        );
    }
    Ok(sums)
}

/// Reads one round and, if the node is challenged in it, what it must prove
/// and to whom.
struct Node {
    store: Arc<Store>,
    chain: Arc<dyn ChainVerifier>,
    account: [u8; 32],
    tenants: Vec<Tenant>,
    records: PathBuf,
}

impl Node {
    async fn duty(&self, genesis: [u8; 32], round: u64) -> Result<Option<(Duty, Vec<Validator>)>> {
        let chain = self.chain.as_ref();
        let window = round / WINDOW_ROUNDS;
        let Some(first) = storage_duty::round_seed(chain, window * WINDOW_ROUNDS).await? else {
            return Ok(None);
        };
        if !storage_duty::drawn(&self.account, window, &first) {
            return Ok(None);
        }
        let mut committed = Vec::new();
        for tenant in &self.tenants {
            if let Some(terms) =
                storage_duty::commitment_in_force(chain, &self.account, &tenant.account, window)
                    .await?
            {
                committed.push((tenant, terms));
            }
        }
        if committed.is_empty() {
            return Ok(None);
        }
        let seed = storage_duty::round_seed(chain, round)
            .await?
            .context("the round has no seed")?;
        let mut held = Vec::with_capacity(committed.len());
        for (tenant, terms) in committed {
            // A commitment the disk no longer gives fails the challenge; the
            // others are still not answered for, since all are sampled.
            held.push(Held {
                tenant: tenant.account,
                owner: tenant.owner,
                sums: sums(&self.store, &self.records, tenant, &terms).await?,
            });
        }
        let validators = storage_duty::members(chain, &self.account, round)
            .await?
            .into_iter()
            .map(|member| Validator {
                account: member.account,
                key: member.key,
                address: member.address,
            })
            .collect();
        let duty = Duty {
            genesis,
            round,
            seed,
            node: self.account,
            held,
        };
        Ok(Some((duty, validators)))
    }
}

/// Answers the challenges in the background until the process ends.
pub(crate) fn spawn(
    responder: Arc<Responder>,
    store: Arc<Store>,
    chain: Arc<dyn ChainVerifier>,
    account: [u8; 32],
    tenants: Vec<Tenant>,
    records: PathBuf,
    round_blocks: u64,
) -> Result<()> {
    if tenants.is_empty() {
        bail!("storage.challenges is on but no tenant in storage.tenants has an `account`");
    }
    info!(
        tenants = tenants.len(),
        "answering storage challenges (ADR-080)"
    );
    let node = Node {
        store,
        chain,
        account,
        tenants,
        records,
    };
    tokio::spawn(async move {
        // The last round looked at: each is attended once.
        let mut looked = None;
        // A duty that cannot be read is tried again, and said once per round.
        let mut told = None;
        loop {
            tokio::time::sleep(LOOK_EVERY).await;
            let now = async {
                node.chain.readiness().await?;
                let genesis = node.chain.signing_genesis_hash().await?;
                let head = node.chain.finalized_head().await?;
                Ok::<_, agent_chain::verifier::ChainError>((genesis, head.number / round_blocks))
            };
            let (genesis, round) = match now.await {
                Ok(now) => now,
                Err(error) => {
                    warn!(%error, "storage challenge: the chain could not be read");
                    continue;
                }
            };
            if looked == Some(round) {
                continue;
            }
            match node.duty(genesis, round).await {
                Ok(None) => looked = Some(round),
                Ok(Some((duty, validators))) => {
                    looked = Some(round);
                    let responder = Arc::clone(&responder);
                    info!(
                        round,
                        validators = validators.len(),
                        "challenged: answering the committee"
                    );
                    tokio::spawn(async move {
                        let names: Vec<String> = validators
                            .iter()
                            .map(|validator| hex::encode(validator.account))
                            .collect();
                        let answers = responder.attend_round(Arc::new(duty), validators).await;
                        for (validator, answer) in names.iter().zip(answers) {
                            match answer {
                                Ok(()) => info!(round, %validator, "challenge answered"),
                                Err(error) => {
                                    warn!(round, %validator, %error, "challenge not answered")
                                }
                            }
                        }
                    });
                }
                Err(error) if told != Some(round) => {
                    told = Some(round);
                    let error = format!("{error:#}");
                    warn!(round, %error, "storage challenge: the duty could not be read");
                }
                Err(_) => {}
            }
        }
    });
    Ok(())
}
