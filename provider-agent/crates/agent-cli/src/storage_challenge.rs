//! The node's side of the storage challenge (ADR-080): it accepts the
//! commitments its tenants propose, and in a challenge window reads its duty
//! from the chain and answers the validators of its committee. Off unless
//! `storage.challenges` is set.

use std::sync::Arc;
use std::time::Duration;

use agent_chain::storage_duty::{self, Terms, WINDOW_ROUNDS};
use agent_chain::verifier::ChainVerifier;
use agent_core::identity::IdentityManager;
use agent_core::StorageSettings;
use agent_storage::attend::{Duty, Held, Responder, Validator};
use agent_storage::challenge::{Sums, LEAF_BYTES};
use agent_storage::commitments::{RecordError, Records};
use agent_storage::store::TenantKey;
use anyhow::{bail, Context, Result};
use tracing::{debug, info, warn};

/// How often the finalized head is looked at.
const LOOK_EVERY: Duration = Duration::from_secs(3);
/// The most tenants one node holds commitments for (ADR-080 §2).
const MAX_TENANTS: usize = 64;

/// A tenant whose commitments the node answers for.
#[derive(Debug, Clone)]
pub(crate) struct Tenant {
    account: [u8; 32],
    owner: TenantKey,
}

/// The fewest challenge leaves a commitment of this node may have.
pub(crate) fn minimum_leaves(settings: &StorageSettings) -> Result<u64> {
    let bytes = settings
        .commitment_min_bytes
        .context("storage.challenges is on: set storage.commitment_min_bytes")?;
    Ok(bytes.div_ceil(LEAF_BYTES as u64).max(1))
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
    if tenants.len() > MAX_TENANTS {
        bail!("storage.tenants: at most {MAX_TENANTS} tenants may have an account");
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

/// The tree of a tenant's commitment, which must give the terms the chain
/// holds.
fn sums(records: &Records, tenant: &Tenant, terms: &Terms) -> Result<Sums> {
    let sums = records
        .sums(&tenant.owner, &terms.root)
        .with_context(|| format!("the commitment of {}", hex::encode(tenant.account)))?;
    if sums.commitment().leaves != terms.leaves {
        bail!(
            "the chain holds another size for the commitment of {}",
            hex::encode(tenant.account)
        );
    }
    Ok(sums)
}

/// Reads one round and, if the node is challenged in it, what it must prove
/// and to whom.
struct Node {
    records: Arc<Records>,
    chain: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    tenants: Vec<Tenant>,
    min_leaves: u64,
}

impl Node {
    /// Accepts the proposals whose list the node holds, takes again a list
    /// that went bad, and lets go of the lists the chain needs no more.
    async fn settle(&self, round: u64, height: u64) {
        for tenant in &self.tenants {
            // One tenant's trouble does not leave out the others.
            if let Err(error) = self.settle_tenant(tenant, round, height).await {
                let error = format!("{error:#}");
                let who = hex::encode(tenant.account);
                warn!(round, tenant = %who, %error, "storage commitments could not be settled");
            }
        }
    }

    async fn settle_tenant(&self, tenant: &Tenant, round: u64, height: u64) -> Result<()> {
        let chain = self.chain.as_ref();
        let window = round / WINDOW_ROUNDS;
        let in_use =
            storage_duty::terms_in_use(chain, &self.account, &tenant.account, window).await?;
        let proposal = storage_duty::proposal(chain, &self.account, &tenant.account)
            .await?
            .filter(|proposal| u64::from(proposal.expires_at) > height);
        let needed: Vec<_> = in_use
            .iter()
            .map(|terms| terms.root)
            .chain(proposal.map(|proposal| proposal.terms.root))
            .collect();
        self.records.keep(&tenant.owner, &needed)?;
        let who = hex::encode(tenant.account);
        for terms in &in_use {
            if self.records.sums(&tenant.owner, &terms.root).is_ok() {
                continue;
            }
            match self
                .records
                .accept(&tenant.owner, &terms.root, terms.leaves)
                .await
            {
                Ok(()) => info!(tenant = %who, "a storage commitment list was taken again"),
                Err(error) => warn!(
                    tenant = %who, %error,
                    "no good list for a commitment in force: the tenant has to run `object commit`"
                ),
            }
        }
        let Some(proposal) = proposal else {
            return Ok(());
        };
        if proposal.terms.leaves < self.min_leaves {
            debug!(tenant = %who, "a proposed commitment is below storage.commitment_min_bytes");
            return Ok(());
        }
        match self
            .records
            .accept(&tenant.owner, &proposal.terms.root, proposal.terms.leaves)
            .await
        {
            Ok(()) => {
                storage_duty::accept_commitment(
                    chain,
                    self.identity.as_ref(),
                    &self.account,
                    &tenant.account,
                    &proposal,
                )
                .await?;
                info!(tenant = %who, "storage commitment accepted; waiting for the chain");
            }
            Err(RecordError::Unknown) => {
                debug!(tenant = %who, "a proposal names terms this node has no list for");
            }
            Err(error) => warn!(tenant = %who, %error, "a proposal was not accepted"),
        }
        Ok(())
    }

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
                sums: sums(&self.records, tenant, &terms)?,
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

/// Answers a round's committee in its own task.
fn answer(responder: Arc<Responder>, duty: Duty, validators: Vec<Validator>) {
    let round = duty.round;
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
                Err(error) => warn!(round, %validator, %error, "challenge not answered"),
            }
        }
    });
}

/// Accepts commitments and answers challenges in the background until the
/// process ends.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn(
    responder: Arc<Responder>,
    records: Arc<Records>,
    chain: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    tenants: Vec<Tenant>,
    min_leaves: u64,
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
        records,
        chain,
        identity,
        account,
        tenants,
        min_leaves,
    };
    tokio::spawn(async move {
        // The last round looked at: each is attended once.
        let mut looked = None;
        // A duty that cannot be read is tried again, and said once per round.
        let mut told = None;
        // Proposals are looked at once per round.
        let mut settled = None;
        loop {
            tokio::time::sleep(LOOK_EVERY).await;
            let now = async {
                node.chain.readiness().await?;
                let genesis = node.chain.signing_genesis_hash().await?;
                let head = node.chain.finalized_head().await?;
                Ok::<_, agent_chain::verifier::ChainError>((genesis, head.number))
            };
            let (genesis, height) = match now.await {
                Ok(now) => now,
                Err(error) => {
                    warn!(%error, "storage challenge: the chain could not be read");
                    continue;
                }
            };
            let round = height / round_blocks;
            // The duty first: the node has a bounded time to connect.
            if looked != Some(round) {
                match node.duty(genesis, round).await {
                    Ok(None) => looked = Some(round),
                    Ok(Some((duty, validators))) => {
                        looked = Some(round);
                        answer(Arc::clone(&responder), duty, validators);
                    }
                    Err(error) if told != Some(round) => {
                        told = Some(round);
                        let error = format!("{error:#}");
                        warn!(round, %error, "storage challenge: the duty could not be read");
                    }
                    Err(_) => {}
                }
            }
            if settled != Some(round) {
                settled = Some(round);
                node.settle(round, height).await;
            }
        }
    });
    Ok(())
}
