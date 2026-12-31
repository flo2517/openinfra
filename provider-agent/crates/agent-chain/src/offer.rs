//! ADR-049 §2 (issue #337) -- the Agent publishes its own offer.
//!
//! `pallet-resource-market`'s `announce_offer_for`, `remove_offer_for` and
//! `declare_offer_attributes_for` (call_index 2, 3, 5) were the Control Plane's
//! root-gated delegations (`AnnounceOrigin`) and are retired. The provider
//! signs its own `announce_offer` (call_index 0) and `declare_offer_attributes`
//! (call_index 4) with the same key and submitter as its bond, activation and
//! confirmations. It signs `remove_offer` (call_index 1) only while its operator
//! has paused it ([`agent_core::pause`], ADR-044 Amendment 7), or when it
//! starts in `chain_mode: off` ([`withdraw_left_offer`], Amendment 8).
//!
//! **Decision as a pure function.** [`decide_offer`] compares the finalized
//! `Offers[self]` with what this Agent would publish (its total CPU, RAM and
//! storage, its zone and VM capability) and yields at most ONE step per tick:
//! announce when the offer is absent or its capacity differs, then declare the
//! attributes when the zone or VM capability differ. The pallet requires an
//! Active provider (`ProviderNotActive`), so nothing is submitted before that.
//! While paused, the one step is to withdraw the offer if there is one.
//!
//! [`offer_once`] submits one step and waits (bounded, [`SubmitTiming`]) for the
//! finalized offer to move off that step; [`spawn_offer_loop`] repeats on a
//! bounded cadence for the life of the daemon, keeping the offer in sync with
//! the Agent's inventory (the Control Plane's old reconciler did this for it).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use agent_core::local_state::LocalState;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::activate::{decode_provider_status, ProviderStatus};
use crate::bond::providers_storage_key;
use crate::codec::{self, CodecError};
use crate::submit::{sign_and_submit, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// `pallet-resource-market`'s index in `construct_runtime`.
pub const RESOURCE_MARKET_PALLET_INDEX: u8 = 11;
/// The pallet's name in storage keys.
pub const RESOURCE_MARKET_PALLET_NAME: &str = "ResourceMarket";
/// `announce_offer`'s `call_index`.
pub const ANNOUNCE_OFFER_CALL_INDEX: u8 = 0;
/// `remove_offer`'s `call_index`.
pub const REMOVE_OFFER_CALL_INDEX: u8 = 1;
/// `declare_offer_attributes`' `call_index`.
pub const DECLARE_OFFER_ATTRIBUTES_CALL_INDEX: u8 = 4;
/// `declare_offer_gpu`'s `call_index` (ADR-054 §3.4).
pub const DECLARE_OFFER_GPU_CALL_INDEX: u8 = 6;
/// Bound on the declared zone name: the runtime's `MaxZoneLen`.
pub const MAX_ZONE_LEN: usize = 64;

/// What this Agent publishes, from its own inventory and config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredOffer {
    /// Millicores (1000 = one core), the unit the Control Plane's scheduler
    /// and the on-chain scheduling use.
    pub cpu_millicores: u32,
    pub ram_mb: u64,
    pub storage_gb: u64,
    pub zone: String,
    pub virtualization_capable: bool,
    /// ADR-054 §3.4: GPUs to declare; 0 with an empty class means none.
    pub gpu_count: u8,
    pub gpu_class: String,
    /// The host's GPUs could not be read: whatever the chain holds stays, so
    /// one failed probe does not withdraw a declared offer.
    pub gpus_unknown: bool,
}

impl DesiredOffer {
    /// Leaves the finalized GPU declaration as it is.
    pub fn with_unknown_gpus(mut self) -> Self {
        self.gpus_unknown = true;
        self
    }

    /// Declares GPU capacity (`agent_inventory::offered_gpus`); without this
    /// the offer declares none.
    pub fn with_gpus(mut self, gpus: Option<(u8, &str)>) -> Self {
        let (count, class) = gpus.unwrap_or((0, ""));
        self.gpu_count = count;
        self.gpu_class = class.to_string();
        self
    }

    /// From the inventory's float core count and signed totals, clamping like
    /// the Control Plane did (a negative total is zero, an overflow saturates).
    pub fn from_inventory(
        cpu_cores: f32,
        ram_mb: i64,
        storage_gb: i64,
        zone: &str,
        virtualization_capable: bool,
    ) -> Self {
        let millicores = (f64::from(cpu_cores) * 1000.0).round();
        Self {
            cpu_millicores: millicores.clamp(0.0, f64::from(u32::MAX)) as u32,
            ram_mb: ram_mb.max(0) as u64,
            storage_gb: storage_gb.max(0) as u64,
            zone: zone.to_string(),
            virtualization_capable,
            gpu_count: 0,
            gpu_class: String::new(),
            gpus_unknown: false,
        }
    }
}

/// `announce_offer(cpu, ram, storage, capabilities)`: the three fixed-width
/// little-endian numbers, then a compact-length-prefixed capabilities blob
/// (empty: this Agent sets no capability tags, as the Control Plane did not).
pub fn announce_offer_call(offer: &DesiredOffer) -> Vec<u8> {
    let mut call = vec![RESOURCE_MARKET_PALLET_INDEX, ANNOUNCE_OFFER_CALL_INDEX];
    call.extend_from_slice(&offer.cpu_millicores.to_le_bytes());
    call.extend_from_slice(&offer.ram_mb.to_le_bytes());
    call.extend_from_slice(&offer.storage_gb.to_le_bytes());
    call.extend_from_slice(&codec::compact_encode(0));
    call
}

/// `declare_offer_attributes(zone, virtualization_capable)`: a compact-length
/// prefixed zone, then the bool as one byte.
pub fn declare_offer_attributes_call(offer: &DesiredOffer) -> Result<Vec<u8>, OfferError> {
    let zone = offer.zone.as_bytes();
    if zone.len() > MAX_ZONE_LEN {
        return Err(OfferError::ZoneTooLong { len: zone.len() });
    }
    let mut call = vec![
        RESOURCE_MARKET_PALLET_INDEX,
        DECLARE_OFFER_ATTRIBUTES_CALL_INDEX,
    ];
    call.extend_from_slice(&codec::compact_encode(zone.len() as u64));
    call.extend_from_slice(zone);
    call.push(u8::from(offer.virtualization_capable));
    Ok(call)
}

/// `Offers[account]`'s storage key.
pub fn offers_storage_key(account: &[u8; 32]) -> Vec<u8> {
    codec::map_storage_key(RESOURCE_MARKET_PALLET_NAME, "Offers", account)
}

/// The finalized offer's facts the decision compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedOffer {
    pub cpu_millicores: u32,
    pub ram_mb: u64,
    pub storage_gb: u64,
    pub zone: Vec<u8>,
    pub virtualization_capable: bool,
    pub gpu_count: u8,
    pub gpu_class: Vec<u8>,
}

/// Decodes `ResourceOffer { cpu u32, ram u64, storage u64, capabilities
/// BoundedVec<u8>, zone BoundedVec<u8>, virtualization_capable bool,
/// gpu_count u8, gpu_class BoundedVec<u8> }`.
/// Fail-closed: truncation, trailing bytes or a non-0/1 bool are errors.
pub fn decode_offer(bytes: &[u8]) -> Result<FinalizedOffer, CodecError> {
    const FIXED: usize = 4 + 8 + 8;
    if bytes.len() < FIXED {
        return Err(CodecError::Truncated(format!(
            "Offers value is {} bytes, shorter than its {FIXED} fixed bytes",
            bytes.len()
        )));
    }
    let cpu = u32::from_le_bytes(bytes[0..4].try_into().expect("4 bytes"));
    let ram = u64::from_le_bytes(bytes[4..12].try_into().expect("8 bytes"));
    let storage = u64::from_le_bytes(bytes[12..20].try_into().expect("8 bytes"));
    let mut offset = FIXED;
    let mut take_blob = |what: &str| -> Result<Vec<u8>, CodecError> {
        let (len, used) = codec::compact_decode(&bytes[offset..])?;
        let start = offset + used;
        let end = start
            .checked_add(len as usize)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| CodecError::Truncated(format!("Offers {what} runs past the value")))?;
        offset = end;
        Ok(bytes[start..end].to_vec())
    };
    let _capabilities = take_blob("capabilities")?;
    let zone = take_blob("zone")?;
    let (flag, gpu_count, class_start) = match &bytes[offset..] {
        [flag @ (0 | 1), gpu_count, ..] => (*flag, *gpu_count, offset + 2),
        rest => {
            return Err(CodecError::InvalidFormat(format!(
                "Offers value must continue with a bool byte (0 or 1) and gpu_count, found {} byte(s): {rest:?}",
                rest.len()
            )))
        }
    };
    let (class_len, used) = codec::compact_decode(&bytes[class_start..])?;
    let end = (class_start + used)
        .checked_add(class_len as usize)
        .ok_or_else(|| CodecError::Truncated("Offers gpu_class runs past the value".into()))?;
    if end != bytes.len() {
        return Err(CodecError::InvalidFormat(format!(
            "Offers gpu_class must end the value: expected {end} bytes, found {}",
            bytes.len()
        )));
    }
    Ok(FinalizedOffer {
        cpu_millicores: cpu,
        ram_mb: ram,
        storage_gb: storage,
        zone,
        virtualization_capable: flag == 1,
        gpu_count,
        gpu_class: bytes[class_start + used..end].to_vec(),
    })
}

/// What [`decide_offer`] concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferPlan {
    /// Not Active (or not registered): the pallet would refuse
    /// `ProviderNotActive`; nothing to do yet.
    NotActive,
    /// Submit `announce_offer`: absent, or capacity differs.
    Announce,
    /// Submit `declare_offer_attributes`: zone or VM capability differ.
    DeclareAttributes,
    /// Submit `declare_offer_gpu`: the declared GPUs differ.
    DeclareGpu,
    /// Submit `remove_offer`: paused, and an offer stands.
    Withdraw,
    /// The finalized offer already matches (paused: there is none).
    InSync,
}

/// The decision as a pure function over finalized facts.
pub fn decide_offer(
    status: Option<ProviderStatus>,
    current: Option<&FinalizedOffer>,
    desired: &DesiredOffer,
) -> OfferPlan {
    if status != Some(ProviderStatus::Active) {
        return OfferPlan::NotActive;
    }
    let Some(current) = current else {
        return OfferPlan::Announce;
    };
    if current.cpu_millicores != desired.cpu_millicores
        || current.ram_mb != desired.ram_mb
        || current.storage_gb != desired.storage_gb
    {
        return OfferPlan::Announce;
    }
    if current.zone != desired.zone.as_bytes()
        || current.virtualization_capable != desired.virtualization_capable
    {
        return OfferPlan::DeclareAttributes;
    }
    if !desired.gpus_unknown
        && (current.gpu_count != desired.gpu_count
            || current.gpu_class != desired.gpu_class.as_bytes())
    {
        return OfferPlan::DeclareGpu;
    }
    OfferPlan::InSync
}

/// `declare_offer_gpu(gpu_count, gpu_class)`.
pub fn declare_offer_gpu_call(offer: &DesiredOffer) -> Vec<u8> {
    let mut call = vec![
        RESOURCE_MARKET_PALLET_INDEX,
        DECLARE_OFFER_GPU_CALL_INDEX,
        offer.gpu_count,
    ];
    call.extend_from_slice(&codec::compact_encode(offer.gpu_class.len() as u64));
    call.extend_from_slice(offer.gpu_class.as_bytes());
    call
}

/// `remove_offer()`: the pallet takes the signer's own offer away. Leases
/// already placed keep their committed capacity and run on.
pub fn remove_offer_call() -> Vec<u8> {
    vec![RESOURCE_MARKET_PALLET_INDEX, REMOVE_OFFER_CALL_INDEX]
}

#[derive(Debug, thiserror::Error)]
pub enum OfferError {
    #[error("the configured zone is {len} bytes; the runtime bounds it at {MAX_ZONE_LEN}")]
    ZoneTooLong { len: usize },
    #[error("announce_offer needs cpu, ram and storage all above zero (the pallet's InvalidResources guard); the inventory reports cpu={cpu_millicores}m ram={ram_mb}MB storage={storage_gb}GB")]
    EmptyInventory {
        cpu_millicores: u32,
        ram_mb: u64,
        storage_gb: u64,
    },
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// The pause was lifted while a retry was waiting: nothing is sent, and an offer that stands is the
    /// running Agent's to withdraw again.
    #[error("the pause was lifted before the withdrawal was retried, so nothing was sent")]
    WithdrawAbandoned,
    #[error(transparent)]
    Chain(#[from] ChainError),
}

/// What [`offer_once`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferOutcome {
    NotActive,
    InSync,
    /// One step was submitted and the finalized offer moved off it.
    Published(OfferPlan),
}

/// `desired` is `None` while paused. The pallet removes an offer whatever the
/// provider's status, and whatever the offer holds, so neither is read then.
async fn read_plan(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    desired: Option<&DesiredOffer>,
) -> Result<OfferPlan, OfferError> {
    let Some(desired) = desired else {
        let current = verifier
            .read_storage_finalized(&offers_storage_key(account))
            .await?;
        return Ok(match current {
            Some(_) => OfferPlan::Withdraw,
            None => OfferPlan::InSync,
        });
    };
    let status = verifier
        .read_storage_finalized(&providers_storage_key(account))
        .await?
        .map(|bytes| decode_provider_status(&bytes))
        .transpose()?;
    let current = verifier
        .read_storage_finalized(&offers_storage_key(account))
        .await?
        .map(|bytes| decode_offer(&bytes))
        .transpose()?;
    Ok(decide_offer(status, current.as_ref(), desired))
}

/// One tick: decide from finalized state and submit at most one step, then
/// wait (bounded) for the finalized offer to move off it. A timeout is an
/// error and the step may still land; the next tick re-reads first.
pub async fn offer_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    desired: &DesiredOffer,
    timing: &SubmitTiming,
) -> Result<OfferOutcome, OfferError> {
    one_step(verifier, identity, account, Some(desired), timing).await
}

/// Withdraws this provider's offer, if the finalized chain has one, with the
/// same bounded wait as [`offer_once`]. Leases already placed are untouched.
pub async fn withdraw_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) -> Result<OfferOutcome, OfferError> {
    one_step(verifier, identity, account, None, timing).await
}

/// [`withdraw_once`] for the operator's command. When nothing stands, an offer
/// that the running Agent sent just before the pause may still land: this looks
/// again after the wait that such a step gets. True if an offer was withdrawn.
pub async fn withdraw_and_confirm(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) -> Result<bool, OfferError> {
    withdraw_and_confirm_while(verifier, identity, account, timing, &|| true).await
}

/// [`withdraw_and_confirm`], for a withdrawal that may be retried: `still_wanted` is asked before each
/// retry, so a `resume` during the wait stops the withdrawal instead of acting on a pause that is over.
pub async fn withdraw_and_confirm_while(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
    still_wanted: &(dyn Fn() -> bool + Sync),
) -> Result<bool, OfferError> {
    let mut tries = 0;
    loop {
        tries += 1;
        match withdraw_and_confirm_once(verifier, identity, account, timing).await {
            Ok(withdrawn) => return Ok(withdrawn),
            Err(error) if withdraw_is_worth_retrying(tries, &error) => {
                // A stopped Agent's last extrinsic can still be in the best block: the nonce read from the
                // finalized head is then stale, and the chain never answers, or answers "Stale". The next
                // try reads the offer and the nonce again, after the wait that finality needs.
                warn!(
                    retry_in_secs = timing.finality_wait.as_secs(),
                    "the offer may still stand on the chain: the withdrawal is tried again after this wait"
                );
                tokio::time::sleep(timing.finality_wait).await;
                if !still_wanted() {
                    return Err(OfferError::WithdrawAbandoned);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

/// How many times the operator's withdrawal is tried when the chain does not answer in time.
pub const WITHDRAW_TRIES: u32 = 3;

/// Whether a failed withdrawal is tried again: a chain that did not answer in time, or a node that
/// refused the extrinsic as stale (its nonce was used by an extrinsic still in the best block), and only
/// while tries are left. Any other refusal, a codec failure or a bad zone is final.
pub fn withdraw_is_worth_retrying(tries: u32, error: &OfferError) -> bool {
    if tries >= WITHDRAW_TRIES {
        return false;
    }
    match error {
        OfferError::Chain(ChainError::Timeout) => true,
        OfferError::Chain(ChainError::Rpc(message)) => message.contains("Stale"),
        _ => false,
    }
}

async fn withdraw_and_confirm_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) -> Result<bool, OfferError> {
    let mut outcome = withdraw_once(verifier, identity, account, timing).await?;
    if outcome == OfferOutcome::InSync {
        tokio::time::sleep(timing.finality_wait).await;
        outcome = withdraw_once(verifier, identity, account, timing).await?;
    }
    Ok(outcome == OfferOutcome::Published(OfferPlan::Withdraw))
}

#[cfg(test)]
mod withdraw_retry_tests {
    use super::*;

    #[test]
    fn a_timeout_is_tried_again_and_only_while_tries_are_left() {
        let timeout = OfferError::Chain(ChainError::Timeout);
        assert!(withdraw_is_worth_retrying(1, &timeout));
        assert!(withdraw_is_worth_retrying(WITHDRAW_TRIES - 1, &timeout));
        assert!(!withdraw_is_worth_retrying(WITHDRAW_TRIES, &timeout));
        let refused = OfferError::Chain(ChainError::Source("refused".into()));
        assert!(!withdraw_is_worth_retrying(1, &refused));
        assert!(!withdraw_is_worth_retrying(
            1,
            &OfferError::ZoneTooLong { len: 999 }
        ));
        assert!(!withdraw_is_worth_retrying(
            1,
            &OfferError::WithdrawAbandoned
        ));
    }

    #[test]
    fn a_stale_answer_from_the_node_is_tried_again() {
        // The text an operator node returns for an extrinsic whose nonce is already used (the RPC layer
        // wraps the node's error object as `author_submitExtrinsic: {...}`).
        let stale = OfferError::Chain(ChainError::Rpc(
            r#"author_submitExtrinsic: {"code":1010,"message":"Invalid Transaction","data":"Stale"}"#
                .into(),
        ));
        assert!(withdraw_is_worth_retrying(1, &stale));
        assert!(!withdraw_is_worth_retrying(WITHDRAW_TRIES, &stale));
        // Another refusal from the node is not a stale nonce, and is not tried again.
        let priority = OfferError::Chain(ChainError::Rpc(
            r#"author_submitExtrinsic: {"code":1014,"message":"Priority is too low"}"#.into(),
        ));
        assert!(!withdraw_is_worth_retrying(1, &priority));
    }
}

/// The first wait of [`withdraw_left_offer`] after a failure; it doubles up to
/// [`LEFT_OFFER_MAX_RETRY`].
const LEFT_OFFER_FIRST_RETRY: Duration = Duration::from_secs(30);
const LEFT_OFFER_MAX_RETRY: Duration = Duration::from_secs(600);

/// For an Agent that starts in `chain_mode: off`: withdraws the offer an earlier
/// join or mode left, and returns once the finalized chain carries none. It tries
/// for as long as it takes, since a standing offer attracts work this Agent
/// refuses. The chain source is built for each try and dropped with it: `off`
/// keeps no chain connection (ADR-044 Amendment 8).
pub async fn withdraw_left_offer<Connect, Connected>(
    connect: Connect,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) where
    Connect: Fn() -> Connected,
    Connected: std::future::Future<Output = Result<Arc<dyn ChainVerifier>, ChainError>>,
{
    let mut retry = LEFT_OFFER_FIRST_RETRY;
    loop {
        let withdrawn = async {
            let verifier = connect().await?;
            withdraw_and_confirm(&*verifier, identity, account, timing).await
        };
        match withdrawn.await {
            Ok(true) => {
                info!(
                    "chain_mode off: this provider's offer is withdrawn from the finalized chain"
                );
                return;
            }
            Ok(false) => {
                info!("chain_mode off: the finalized chain carries no offer of this provider");
                return;
            }
            Err(error) => warn!(
                %error,
                retry_in_secs = retry.as_secs(),
                "chain_mode off: an offer published earlier may still stand and attract work that this Agent refuses"
            ),
        }
        tokio::time::sleep(retry).await;
        retry = (retry * 2).min(LEFT_OFFER_MAX_RETRY);
    }
}

async fn one_step(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    desired: Option<&DesiredOffer>,
    timing: &SubmitTiming,
) -> Result<OfferOutcome, OfferError> {
    let plan = read_plan(verifier, account, desired).await?;
    let call = match (plan, desired) {
        (OfferPlan::NotActive, _) => return Ok(OfferOutcome::NotActive),
        (OfferPlan::InSync, _) => return Ok(OfferOutcome::InSync),
        (_, None) | (OfferPlan::Withdraw, _) => remove_offer_call(),
        (OfferPlan::Announce, Some(desired)) => {
            if desired.cpu_millicores == 0 || desired.ram_mb == 0 || desired.storage_gb == 0 {
                return Err(OfferError::EmptyInventory {
                    cpu_millicores: desired.cpu_millicores,
                    ram_mb: desired.ram_mb,
                    storage_gb: desired.storage_gb,
                });
            }
            announce_offer_call(desired)
        }
        (OfferPlan::DeclareAttributes, Some(desired)) => declare_offer_attributes_call(desired)?,
        (OfferPlan::DeclareGpu, Some(desired)) => declare_offer_gpu_call(desired),
    };
    sign_and_submit(verifier, identity, account, &call).await?;
    info!(
        ?plan,
        "offer step submitted (provider-signed, ADR-049 §2); waiting for the finalized offer"
    );
    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        match read_plan(verifier, account, desired).await {
            Ok(next) if next != plan => return Ok(OfferOutcome::Published(plan)),
            Ok(_) => {}
            Err(error) => {
                warn!(%error, "offer finality wait: the finalized read failed; polling on")
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(OfferError::Chain(ChainError::Timeout));
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

/// The loop's steady-state cadence: 60 s once the offer is in sync. The offer
/// tracks the inventory, which changes rarely; a slow bounded cadence costs one
/// finalized read pair per tick.
pub const OFFER_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// The cadence while the offer is NOT yet published: not Active, a chain that
/// is still syncing, or a failed step. Short and bounded so a provider that
/// just became Active (or whose light client just finished syncing) is a
/// scheduling candidate within seconds, not a full steady-state interval.
pub const OFFER_RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// The daemon's offer loop (`verify` and `pull` modes): runs for the life of
/// the process. Waiting and in-sync states log on transition only; failures log
/// every tick. Must be constructed from within a Tokio runtime context.
///
/// Nothing is published while the operator has a change of chain to confirm: a
/// lease the offer attracts would not be started. While the operator has paused
/// the Agent ([`agent_core::pause`], looked up at `state_path` on every turn),
/// the offer is withdrawn instead, on any chain.
///
/// Nothing is published either until `can_start` is true: until then a new
/// workload would not start on this host. An offer that already stands is left
/// as it is, so a restart while a registry is down takes nothing back.
///
/// With no storage left to offer, the offer is withdrawn: the pallet refuses an
/// offer of 0 GB, and the larger one that stands would keep attracting orders.
pub fn spawn_offer_loop(
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    desired: DesiredOffer,
    local_state: Arc<LocalState>,
    state_path: PathBuf,
    can_start: watch::Receiver<bool>,
) {
    spawn_offer_loop_live(
        verifier,
        identity,
        account,
        move || desired.clone(),
        local_state,
        state_path,
        can_start,
    );
}

/// As `spawn_offer_loop`, but the offer is read at each pass: a fact that is only known after the
/// Agent started (the VM backend has started) reaches the chain without a restart.
pub fn spawn_offer_loop_live(
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    desired: impl Fn() -> DesiredOffer + Send + 'static,
    local_state: Arc<LocalState>,
    state_path: PathBuf,
    can_start: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let timing = SubmitTiming::default();
        let mut last_quiet: Option<&'static str> = None;
        loop {
            let paused = agent_core::pause::is_paused(&state_path).unwrap_or_else(|error| {
                warn!(%error, "cannot tell whether the operator paused this Agent: nothing is published");
                false
            });
            // Short of fees, the offer goes too: it would draw orders that this
            // Agent refuses. Not with the units that close its open orders. A pause
            // withdraws it in every case (ADR-044 Amendment 11); the check below only
            // gates publishing. A fee status that cannot be read publishes nothing.
            let fee_read = local_state.fee_status();
            if let Err(error) = &fee_read {
                if !paused {
                    warn!(%error, "cannot read this Agent's fees: no offer is published");
                    tokio::time::sleep(OFFER_RETRY_INTERVAL).await;
                    continue;
                }
            }
            let fees = fee_read.ok().flatten().filter(|fees| !fees.takes_orders);
            let can_withdraw = fees.is_some_and(|fees| {
                fees.free
                    >= fees
                        .reserved
                        .saturating_add(agent_core::fees::WITHDRAW_OFFER_FEE)
            });
            if !paused
                && (!agent_core::pause::takes_work(&state_path)
                    || local_state.awaits_chain()
                    || local_state.check_new_work().is_err()
                    || (fees.is_some() && !can_withdraw))
            {
                if last_quiet != Some("no_new_work") {
                    info!("the offer is not published while this Agent takes no new work");
                    last_quiet = Some("no_new_work");
                }
                tokio::time::sleep(OFFER_RETRY_INTERVAL).await;
                continue;
            }
            let withdraw = paused || can_withdraw;
            if !withdraw && !*can_start.borrow() {
                if last_quiet != Some("cannot_start") {
                    info!("no offer is published until this host can start a workload");
                    last_quiet = Some("cannot_start");
                }
                tokio::time::sleep(OFFER_RETRY_INTERVAL).await;
                continue;
            }
            // The next sleep: 1 s after a published step (announce is followed
            // at once by declare_offer_attributes), the short retry interval
            // while the offer is not yet published, the steady one when in sync.
            let desired = desired();
            let no_storage = desired.storage_gb == 0;
            let wanted = (!withdraw && !no_storage).then_some(&desired);
            let next = match one_step(&*verifier, &*identity, &account, wanted, &timing).await {
                // The short cadence, so that `resume` is seen within seconds.
                Ok(OfferOutcome::InSync) if paused => {
                    if last_quiet != Some("paused") {
                        info!("paused by the operator: no offer stands on the finalized chain; `agent-cli resume` offers again");
                        last_quiet = Some("paused");
                    }
                    OFFER_RETRY_INTERVAL
                }
                Ok(OfferOutcome::InSync) if withdraw => {
                    if last_quiet != Some("short_of_fees") {
                        info!("short of fees: no offer stands on the finalized chain until the account is funded");
                        last_quiet = Some("short_of_fees");
                    }
                    OFFER_RETRY_INTERVAL
                }
                Ok(OfferOutcome::InSync) if no_storage => {
                    if last_quiet != Some("no_storage") {
                        warn!("no storage is left to offer: no offer stands on the finalized chain until some is free again");
                        last_quiet = Some("no_storage");
                    }
                    OFFER_CHECK_INTERVAL
                }
                Ok(OfferOutcome::NotActive) => {
                    if last_quiet != Some("not_active") {
                        info!("the provider is not Active yet; the offer is published once it is");
                        last_quiet = Some("not_active");
                    }
                    OFFER_RETRY_INTERVAL
                }
                Ok(OfferOutcome::InSync) => {
                    if last_quiet != Some("in_sync") {
                        info!("the finalized offer matches this Agent's inventory");
                        last_quiet = Some("in_sync");
                    }
                    OFFER_CHECK_INTERVAL
                }
                Ok(OfferOutcome::Published(step)) => {
                    info!(?step, "offer step landed in verified finalized state");
                    last_quiet = None;
                    Duration::from_secs(1)
                }
                Err(error) => {
                    warn!(%error, "offer publication failed; retrying on the short bounded cadence");
                    last_quiet = None;
                    OFFER_RETRY_INTERVAL
                }
            };
            tokio::time::sleep(next).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;

    fn desired() -> DesiredOffer {
        DesiredOffer {
            cpu_millicores: 2000,
            ram_mb: 4096,
            storage_gb: 100,
            zone: "eu".to_string(),
            virtualization_capable: true,
            gpu_count: 0,
            gpu_class: String::new(),
            gpus_unknown: false,
        }
    }

    #[test]
    fn a_gpu_difference_declares_the_gpus_with_the_expected_bytes() {
        let offer = desired().with_gpus(Some((2, "nvidia-t4")));
        let current = decode_offer(&offer_bytes(&desired(), "eu", true)).unwrap();
        assert_eq!(
            decide_offer(Some(ProviderStatus::Active), Some(&current), &offer),
            OfferPlan::DeclareGpu
        );
        let mut expected = vec![0x0b, 0x06, 0x02, 0x24];
        expected.extend_from_slice(b"nvidia-t4");
        assert_eq!(declare_offer_gpu_call(&offer), expected);
    }

    #[test]
    fn unread_gpus_leave_the_finalized_declaration_alone() {
        let declared = desired().with_gpus(Some((2, "nvidia-t4")));
        let current = decode_offer(&offer_bytes(&declared, "eu", true)).unwrap();
        let active = Some(ProviderStatus::Active);
        assert_eq!(
            decide_offer(active, Some(&current), &desired()),
            OfferPlan::DeclareGpu,
            "a host read as having none withdraws them"
        );
        let unread = desired().with_unknown_gpus();
        assert_eq!(
            decide_offer(active, Some(&current), &unread),
            OfferPlan::InSync
        );
    }

    fn offer_bytes(offer: &DesiredOffer, zone: &str, vm: bool) -> Vec<u8> {
        let mut value = Vec::new();
        value.extend_from_slice(&offer.cpu_millicores.to_le_bytes());
        value.extend_from_slice(&offer.ram_mb.to_le_bytes());
        value.extend_from_slice(&offer.storage_gb.to_le_bytes());
        value.extend_from_slice(&codec::compact_encode(0));
        value.extend_from_slice(&codec::compact_encode(zone.len() as u64));
        value.extend_from_slice(zone.as_bytes());
        value.push(u8::from(vm));
        value.push(offer.gpu_count);
        value.extend_from_slice(&codec::compact_encode(offer.gpu_class.len() as u64));
        value.extend_from_slice(offer.gpu_class.as_bytes());
        value
    }

    fn test_identity() -> (Arc<dyn IdentityManager>, [u8; 32], tempfile::TempDir) {
        let seed = [0x44u8; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity");
        let account = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        (Arc::new(identity), account, dir)
    }

    fn set_status(chain: &TestChain, account: &[u8; 32], status: u8) {
        let mut record = Vec::new();
        record.extend_from_slice(account);
        record.extend_from_slice(account);
        record.push(status);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(account), record);
    }

    fn fast_timing() -> SubmitTiming {
        SubmitTiming {
            finality_wait: Duration::from_millis(300),
            poll_interval: Duration::from_millis(10),
            max_attempts: 1,
            retry_backoff: Duration::from_millis(1),
        }
    }

    #[test]
    fn the_calls_encode_to_golden_bytes() {
        // announce_offer(cpu=2000, ram=4096, storage=100, capabilities=[]).
        let mut expected = vec![0x0b, 0x00];
        expected.extend_from_slice(&[0xd0, 0x07, 0x00, 0x00]);
        expected.extend_from_slice(&[0x00, 0x10, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[0x64, 0, 0, 0, 0, 0, 0, 0]);
        expected.push(0x00);
        assert_eq!(announce_offer_call(&desired()), expected);
        // declare_offer_attributes(zone="eu", virtualization_capable=true).
        assert_eq!(
            declare_offer_attributes_call(&desired()).unwrap(),
            vec![0x0b, 0x04, 0x08, b'e', b'u', 0x01]
        );
        let long = DesiredOffer {
            zone: "z".repeat(MAX_ZONE_LEN + 1),
            ..desired()
        };
        assert!(matches!(
            declare_offer_attributes_call(&long),
            Err(OfferError::ZoneTooLong { .. })
        ));
    }

    #[test]
    fn the_inventory_maps_like_the_control_plane_did() {
        let offer = DesiredOffer::from_inventory(2.0, 4096, 100, "eu", false);
        assert_eq!(offer.cpu_millicores, 2000);
        assert_eq!((offer.ram_mb, offer.storage_gb), (4096, 100));
        let clamped = DesiredOffer::from_inventory(1e12, -5, -5, "", false);
        assert_eq!(clamped.cpu_millicores, u32::MAX);
        assert_eq!((clamped.ram_mb, clamped.storage_gb), (0, 0));
    }

    #[test]
    fn decode_offer_round_trips_and_is_fail_closed() {
        let offer = desired();
        let decoded = decode_offer(&offer_bytes(&offer, "eu", true)).unwrap();
        assert_eq!(decoded.cpu_millicores, 2000);
        assert_eq!(decoded.zone, b"eu");
        assert!(decoded.virtualization_capable);
        let mut bad_bool = offer_bytes(&offer, "eu", true);
        let bool_at = bad_bool.len() - 3; // bool, gpu_count, empty gpu_class
        bad_bool[bool_at] = 2;
        assert!(decode_offer(&bad_bool).is_err());
        let mut trailing = offer_bytes(&offer, "eu", true);
        trailing.push(0);
        assert!(decode_offer(&trailing).is_err());
        assert!(decode_offer(&offer_bytes(&offer, "eu", true)[..10]).is_err());
        // A 64-byte zone uses the two-byte compact mode and still decodes.
        let long_zone = "z".repeat(MAX_ZONE_LEN);
        assert_eq!(
            decode_offer(&offer_bytes(&offer, &long_zone, false))
                .unwrap()
                .zone
                .len(),
            MAX_ZONE_LEN
        );
    }

    #[test]
    fn decide_offer_takes_one_step_at_a_time() {
        let want = desired();
        let fin = |cpu: u32, zone: &str, vm: bool| FinalizedOffer {
            gpu_count: 0,
            gpu_class: Vec::new(),
            cpu_millicores: cpu,
            ram_mb: want.ram_mb,
            storage_gb: want.storage_gb,
            zone: zone.as_bytes().to_vec(),
            virtualization_capable: vm,
        };
        let active = Some(ProviderStatus::Active);
        assert_eq!(decide_offer(None, None, &want), OfferPlan::NotActive);
        assert_eq!(
            decide_offer(Some(ProviderStatus::Verified), None, &want),
            OfferPlan::NotActive
        );
        assert_eq!(decide_offer(active, None, &want), OfferPlan::Announce);
        assert_eq!(
            decide_offer(active, Some(&fin(1000, "eu", true)), &want),
            OfferPlan::Announce
        );
        assert_eq!(
            decide_offer(active, Some(&fin(2000, "", false)), &want),
            OfferPlan::DeclareAttributes
        );
        assert_eq!(
            decide_offer(active, Some(&fin(2000, "eu", true)), &want),
            OfferPlan::InSync
        );
    }

    #[tokio::test]
    async fn an_active_provider_announces_then_declares_then_is_in_sync() {
        let (identity, account, _dir) = test_identity();
        let chain = Arc::new(TestChain::new());
        let want = desired();

        // Not Active: nothing is submitted.
        set_status(&chain, &account, 1);
        let outcome = offer_once(&*chain, &*identity, &account, &want, &fast_timing())
            .await
            .unwrap();
        assert_eq!(outcome, OfferOutcome::NotActive);
        assert_eq!(chain.submission_count(), 0);

        // Active, no offer: announce. The mock lands it with default attributes.
        set_status(&chain, &account, 2);
        let landing = Arc::clone(&chain);
        let announce_want = want.clone();
        tokio::spawn(async move {
            while landing.submission_count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            landing.storage.lock().unwrap().insert(
                offers_storage_key(&account),
                offer_bytes(&announce_want, "", false),
            );
        });
        let outcome = offer_once(&*chain, &*identity, &account, &want, &fast_timing())
            .await
            .unwrap();
        assert_eq!(outcome, OfferOutcome::Published(OfferPlan::Announce));
        let first = chain.submitted_extrinsics();
        assert_eq!(first.len(), 1);
        assert!(first[0].ends_with(&announce_offer_call(&want)));

        // Offer present, attributes differ: declare.
        let landing = Arc::clone(&chain);
        let declare_want = want.clone();
        tokio::spawn(async move {
            while landing.submission_count() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            landing.storage.lock().unwrap().insert(
                offers_storage_key(&account),
                offer_bytes(&declare_want, "eu", true),
            );
        });
        let outcome = offer_once(&*chain, &*identity, &account, &want, &fast_timing())
            .await
            .unwrap();
        assert_eq!(
            outcome,
            OfferOutcome::Published(OfferPlan::DeclareAttributes)
        );
        assert!(chain.submitted_extrinsics()[1]
            .ends_with(&declare_offer_attributes_call(&want).unwrap()));

        // In sync: nothing more is submitted.
        let outcome = offer_once(&*chain, &*identity, &account, &want, &fast_timing())
            .await
            .unwrap();
        assert_eq!(outcome, OfferOutcome::InSync);
        assert_eq!(chain.submission_count(), 2);
    }

    #[tokio::test]
    async fn an_empty_inventory_is_refused_before_any_submission() {
        let (identity, account, _dir) = test_identity();
        let chain = TestChain::new();
        set_status(&chain, &account, 2);
        let empty = DesiredOffer {
            storage_gb: 0,
            ..desired()
        };
        let error = offer_once(&chain, &*identity, &account, &empty, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(error, OfferError::EmptyInventory { .. }));
        assert_eq!(chain.submission_count(), 0);
    }

    /// Takes the offer away once `count` extrinsics were submitted.
    fn lands_the_removal(chain: &Arc<TestChain>, account: [u8; 32], count: usize) {
        let chain = Arc::clone(chain);
        tokio::spawn(async move {
            while chain.submission_count() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            chain
                .storage
                .lock()
                .unwrap()
                .remove(&offers_storage_key(&account));
        });
    }

    #[tokio::test]
    async fn a_withdrawal_removes_a_standing_offer_and_nothing_else() {
        let (identity, account, _dir) = test_identity();
        let chain = Arc::new(TestChain::new());
        // Suspended: the pallet still lets the provider take its offer away.
        set_status(&chain, &account, 3);
        chain.storage.lock().unwrap().insert(
            offers_storage_key(&account),
            offer_bytes(&desired(), "eu", true),
        );
        lands_the_removal(&chain, account, 1);
        let timing = fast_timing();
        let withdraw = || withdraw_once(&*chain, &*identity, &account, &timing);
        assert_eq!(
            withdraw().await.unwrap(),
            OfferOutcome::Published(OfferPlan::Withdraw)
        );
        assert!(chain.submitted_extrinsics()[0].ends_with(&[0x0b, 0x01]));
        assert_eq!(withdraw().await.unwrap(), OfferOutcome::InSync);
        assert_eq!(chain.submission_count(), 1);
    }

    #[tokio::test]
    async fn an_offer_that_lands_just_after_the_pause_is_withdrawn_too() {
        let (identity, account, _dir) = test_identity();
        let chain = Arc::new(TestChain::new());
        set_status(&chain, &account, 2);
        let landing = Arc::clone(&chain);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            landing.storage.lock().unwrap().insert(
                offers_storage_key(&account),
                offer_bytes(&desired(), "", false),
            );
        });
        lands_the_removal(&chain, account, 1);
        let timing = fast_timing();
        let confirm = || withdraw_and_confirm(&*chain, &*identity, &account, &timing);
        assert!(confirm().await.unwrap());
        assert!(chain.submitted_extrinsics()[0].ends_with(&remove_offer_call()));
        assert!(!confirm().await.unwrap());
        assert_eq!(chain.submission_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_in_off_withdraws_a_left_offer_once_the_chain_answers() {
        let (identity, account, _dir) = test_identity();
        let chain = Arc::new(TestChain::new());
        set_status(&chain, &account, 2);
        chain.storage.lock().unwrap().insert(
            offers_storage_key(&account),
            offer_bytes(&desired(), "eu", true),
        );
        lands_the_removal(&chain, account, 1);
        let tries = std::sync::atomic::AtomicUsize::new(0);
        let connect = || {
            let attempt = tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let chain = Arc::clone(&chain) as Arc<dyn ChainVerifier>;
            async move {
                if attempt < 2 {
                    Err(ChainError::ChainSpec("unreachable".into()))
                } else {
                    Ok(chain)
                }
            }
        };
        let timing = fast_timing();
        withdraw_left_offer(connect, &*identity, &account, &timing).await;
        assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(chain.submission_count(), 1);
        assert!(chain.submitted_extrinsics()[0].ends_with(&remove_offer_call()));

        // Nothing stands any more: the next start submits nothing.
        withdraw_left_offer(connect, &*identity, &account, &timing).await;
        assert_eq!(chain.submission_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_that_cannot_look_the_pause_up_signs_nothing() {
        let (identity, account, dir) = test_identity();
        let state = Arc::new(LocalState::open(dir.path().join("state")).unwrap());
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        for standing in [true, false] {
            let chain = Arc::new(TestChain::new());
            set_status(&chain, &account, 2);
            if standing {
                chain.storage.lock().unwrap().insert(
                    offers_storage_key(&account),
                    offer_bytes(&desired(), "eu", true),
                );
            }
            spawn_offer_loop(
                Arc::clone(&chain) as Arc<dyn ChainVerifier>,
                Arc::clone(&identity),
                account,
                desired(),
                Arc::clone(&state),
                file.join("state"),
                watch::channel(true).1,
            );
            tokio::time::sleep(2 * OFFER_CHECK_INTERVAL).await;
            assert_eq!(chain.submission_count(), 0, "standing offer: {standing}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_that_cannot_start_a_workload_offers_nothing_and_takes_nothing_back() {
        // No offer, then the offer of an earlier run with another capacity.
        for standing in [None, Some(1)] {
            let (identity, account, dir) = test_identity();
            let state_path = dir.path().join("state");
            let state = Arc::new(LocalState::open(&state_path).unwrap());
            let chain = Arc::new(TestChain::new());
            set_status(&chain, &account, 2);
            if let Some(cpu_millicores) = standing {
                let old = DesiredOffer {
                    cpu_millicores,
                    ..desired()
                };
                chain
                    .storage
                    .lock()
                    .unwrap()
                    .insert(offers_storage_key(&account), offer_bytes(&old, "eu", true));
            }
            let (can_start, receiver) = watch::channel(false);
            spawn_offer_loop(
                Arc::clone(&chain) as Arc<dyn ChainVerifier>,
                identity,
                account,
                desired(),
                state,
                state_path,
                receiver,
            );
            tokio::time::sleep(10 * OFFER_CHECK_INTERVAL).await;
            assert_eq!(chain.submission_count(), 0, "standing: {standing:?}");

            can_start.send(true).unwrap();
            tokio::time::sleep(2 * OFFER_RETRY_INTERVAL).await;
            let sent = chain.submitted_extrinsics();
            assert!(sent[0].ends_with(&announce_offer_call(&desired())));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_that_starts_paused_withdraws_and_offers_again_only_once_resumed() {
        let (identity, account, dir) = test_identity();
        let state_path = dir.path().join("state");
        let state = Arc::new(LocalState::open(&state_path).unwrap());
        agent_core::pause::pause(&state_path).unwrap();
        let chain = Arc::new(TestChain::new());
        set_status(&chain, &account, 2);
        chain.storage.lock().unwrap().insert(
            offers_storage_key(&account),
            offer_bytes(&desired(), "eu", true),
        );
        lands_the_removal(&chain, account, 1);
        spawn_offer_loop(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            desired(),
            state,
            state_path.clone(),
            watch::channel(true).1,
        );
        tokio::time::sleep(10 * OFFER_CHECK_INTERVAL).await;
        let sent = chain.submitted_extrinsics();
        assert_eq!(
            sent.len(),
            1,
            "the offer is withdrawn once, never announced"
        );
        assert!(sent[0].ends_with(&remove_offer_call()));

        agent_core::pause::resume(&state_path).unwrap();
        tokio::time::sleep(2 * OFFER_RETRY_INTERVAL).await;
        let sent = chain.submitted_extrinsics();
        assert!(sent.len() > 1, "resumed, the Agent offers again");
        assert!(sent[1].ends_with(&announce_offer_call(&desired())));
    }

    /// ADR-044 Amendment 11: short of fees, the offer is withdrawn while the
    /// units allow it, and comes back once the account is funded.
    #[tokio::test(start_paused = true)]
    async fn an_agent_short_of_fees_withdraws_its_offer_until_it_is_funded() {
        use agent_core::fees::{NEW_ORDER_FEES, WITHDRAW_OFFER_FEE};
        let (identity, account, dir) = test_identity();
        let state_path = dir.path().join("state");
        let state = Arc::new(LocalState::open(&state_path).unwrap());
        let chain = Arc::new(TestChain::new());
        set_status(&chain, &account, 2);
        chain.storage.lock().unwrap().insert(
            offers_storage_key(&account),
            offer_bytes(&desired(), "eu", true),
        );
        let fees = |free| state.record_fees(free, Default::default()).unwrap();
        fees(WITHDRAW_OFFER_FEE - 1);
        lands_the_removal(&chain, account, 1);
        spawn_offer_loop(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            desired(),
            Arc::clone(&state),
            state_path,
            watch::channel(true).1,
        );
        tokio::time::sleep(2 * OFFER_RETRY_INTERVAL).await;
        assert_eq!(chain.submission_count(), 0, "the withdrawal can't be paid");

        fees(NEW_ORDER_FEES - 1);
        tokio::time::sleep(10 * OFFER_CHECK_INTERVAL).await;
        let sent = chain.submitted_extrinsics();
        assert_eq!(sent.len(), 1, "withdrawn once, never announced");
        assert!(sent[0].ends_with(&remove_offer_call()));

        fees(1_000);
        tokio::time::sleep(2 * OFFER_RETRY_INTERVAL).await;
        let sent = chain.submitted_extrinsics();
        assert!(sent.len() > 1);
        assert!(sent[1].ends_with(&announce_offer_call(&desired())));
    }

    /// The chain refuses an offer of 0 GB, so an Agent with no storage left takes its offer back instead of
    /// leaving the larger one up, and offers again once some is free.
    #[tokio::test(start_paused = true)]
    async fn an_agent_with_no_storage_left_withdraws_its_offer_until_some_is_free() {
        let (identity, account, dir) = test_identity();
        let state_path = dir.path().join("state");
        let state = Arc::new(LocalState::open(&state_path).unwrap());
        let chain = Arc::new(TestChain::new());
        set_status(&chain, &account, 2);
        chain.storage.lock().unwrap().insert(
            offers_storage_key(&account),
            offer_bytes(&desired(), "eu", true),
        );
        lands_the_removal(&chain, account, 1);
        let free = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let read = Arc::clone(&free);
        spawn_offer_loop_live(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            move || DesiredOffer {
                storage_gb: read.load(std::sync::atomic::Ordering::SeqCst),
                ..desired()
            },
            state,
            state_path,
            watch::channel(true).1,
        );
        tokio::time::sleep(10 * OFFER_CHECK_INTERVAL).await;
        let sent = chain.submitted_extrinsics();
        assert_eq!(sent.len(), 1, "withdrawn once, and nothing else is paid");
        assert!(sent[0].ends_with(&remove_offer_call()));

        free.store(100, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(2 * OFFER_CHECK_INTERVAL).await;
        let sent = chain.submitted_extrinsics();
        assert!(sent.len() > 1, "with storage again, the Agent offers again");
        assert!(sent[1].ends_with(&announce_offer_call(&desired())));
    }

    /// Fees that can't be read say nothing: no offer is published on them, and one that stands stays. A
    /// pause withdraws it all the same (ADR-044 Amendment 11).
    #[tokio::test(start_paused = true)]
    async fn an_agent_that_cannot_read_its_fees_offers_nothing_and_still_withdraws_on_a_pause() {
        for paused in [false, true] {
            let (identity, account, dir) = test_identity();
            let state_path = dir.path().join("state");
            let state = Arc::new(LocalState::open(&state_path).unwrap());
            // The fees are counted over the workloads.
            state.drop_tree_for_tests("workloads-v1");
            assert!(state.fee_status().is_err());
            assert!(state.check_new_work().is_ok(), "only the fees stop it");
            if paused {
                agent_core::pause::pause(&state_path).unwrap();
            }
            let chain = Arc::new(TestChain::new());
            set_status(&chain, &account, 2);
            if paused {
                chain.storage.lock().unwrap().insert(
                    offers_storage_key(&account),
                    offer_bytes(&desired(), "eu", true),
                );
                lands_the_removal(&chain, account, 1);
            }
            spawn_offer_loop(
                Arc::clone(&chain) as Arc<dyn ChainVerifier>,
                identity,
                account,
                desired(),
                state,
                state_path,
                watch::channel(true).1,
            );
            tokio::time::sleep(10 * OFFER_CHECK_INTERVAL).await;
            let sent = chain.submitted_extrinsics();
            assert_eq!(sent.len(), usize::from(paused), "paused: {paused}");
            if paused {
                assert!(sent[0].ends_with(&remove_offer_call()));
            }
        }
    }

    fn pallet_source() -> String {
        std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../blockchain/pallets/resource-market/src/lib.rs"),
        )
        .expect("read the pallet source")
    }

    fn declared_index(source: &str, function: &str) -> Option<u8> {
        let mut last = None;
        for line in source.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[pallet::call_index(") {
                last = value.trim_end_matches(")]").trim().parse().ok();
            }
            if trimmed.starts_with(&format!("pub fn {function}(")) {
                return last;
            }
        }
        None
    }

    #[test]
    fn the_call_indices_match_the_pallet_source() {
        let source = pallet_source();
        assert_eq!(
            declared_index(&source, "announce_offer"),
            Some(ANNOUNCE_OFFER_CALL_INDEX)
        );
        assert_eq!(
            declared_index(&source, "remove_offer"),
            Some(REMOVE_OFFER_CALL_INDEX)
        );
        assert_eq!(
            declared_index(&source, "declare_offer_attributes"),
            Some(DECLARE_OFFER_ATTRIBUTES_CALL_INDEX)
        );
        // The root-gated delegations stay gone (ADR-049 §2, issue #337).
        for retired in [
            "announce_offer_for",
            "remove_offer_for",
            "declare_offer_attributes_for",
        ] {
            assert_eq!(declared_index(&source, retired), None, "{retired} is back");
        }
    }

    #[test]
    fn the_pallet_index_and_zone_bound_match_the_runtime_source() {
        let runtime = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../blockchain/runtime/src/lib.rs"),
        )
        .expect("read the runtime source");
        assert!(
            runtime.contains(&format!("pub const MaxZoneLen: u32 = {MAX_ZONE_LEN};")),
            "the runtime's MaxZoneLen moved; update MAX_ZONE_LEN"
        );
        let mut last = None;
        let mut found = None;
        for line in runtime.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[runtime::pallet_index(") {
                last = value.trim_end_matches(")]").trim().parse::<u8>().ok();
            }
            if trimmed.starts_with("pub type ResourceMarket =") {
                found = last;
            }
        }
        assert_eq!(found, Some(RESOURCE_MARKET_PALLET_INDEX));
    }

    #[tokio::test(start_paused = true)]
    async fn no_offer_is_published_before_the_operator_confirms_the_chain() {
        use agent_core::local_state::{
            RecordChain, WorkloadPhase, WorkloadRecord, WorkloadRuntime,
        };
        const CHAIN: [u8; 32] = [0xaa; 32];
        let chain = Arc::new(TestChain::new());
        let (identity, account, _identity_dir) = test_identity();
        set_status(&chain, &account, 2);
        let dir = tempfile::tempdir().expect("tempdir");
        let state = Arc::new(LocalState::open(dir.path()).expect("open state"));
        state
            .reserve_workload(
                &WorkloadRecord {
                    tenant: None,
                    tenant_network: false,
                    volume_uuid: None,
                    tenant_key: None,
                    gpu_devices: Vec::new(),
                    workload_id: "old".to_string(),
                    lease_id: "1".to_string(),
                    image: "example@sha256:digest".to_string(),
                    spec_hash: [7; 32],
                    container_id: Some("container".to_string()),
                    vm_handle: None,
                    runtime: WorkloadRuntime::Container,
                    phase: WorkloadPhase::Running,
                    egress_mbps: 0,
                    rate_limited: false,
                    lease_end: Some(1_700_000_000),
                    first_lease_end: None,
                    volume_mounts: Vec::new(),
                    security_group_rules: None,
                    security_groups_applied: false,
                    verified_deploy: None,
                    chain: None,
                },
                8,
            )
            .expect("reserve");
        state
            .settle_workload_chain("old", RecordChain::NotOn(CHAIN))
            .expect("settle");
        state.expect_chain();
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        spawn_offer_loop(
            verifier,
            identity,
            account,
            desired(),
            Arc::clone(&state),
            dir.path().to_path_buf(),
            watch::channel(true).1,
        );

        tokio::time::sleep(OFFER_CHECK_INTERVAL).await;
        assert!(chain.submitted_extrinsics().is_empty(), "chain not known");
        state.bind_chain(CHAIN).expect("bind");
        tokio::time::sleep(OFFER_CHECK_INTERVAL).await;
        assert!(chain.submitted_extrinsics().is_empty(), "not confirmed");
        state.confirm_chain(CHAIN).expect("confirm");
        tokio::time::sleep(OFFER_RETRY_INTERVAL * 2).await;
        assert!(!chain.submitted_extrinsics().is_empty());
    }
}
