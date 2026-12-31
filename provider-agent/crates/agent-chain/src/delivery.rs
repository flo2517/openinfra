//! ADR-045 §4's delivery side, Agent half (issue #229 slice 2): for an
//! on-chain-scheduled lease awaiting its spec, poll the lease's mailbox
//! locators (and the operator-configured mailboxes), open the HPKE envelope,
//! verify the spec against the finalized commitment, and hand the verified
//! spec to the deploy hook.
//!
//! **The channel needs no trust (ADR-045 §4).** A mailbox can read nothing
//! (the envelope is sealed to this Agent's key with the lease- and
//! chain-bound `info`), alter nothing undetected (the AEAD plus the v2
//! commitment check refuse any tampering), and its only power is to
//! withhold -- which ADR-038's `DeploymentTimeout` already covers (the
//! watcher's fail-closed abandonment, [`crate::pull`], is unchanged and
//! stays the timeout's owner). This module therefore treats every mailbox
//! answer as untrusted input: size-bounded, hash-verified, and refused by
//! name on any mismatch.
//!
//! **The protocol.** Two operations over plain HTTP/1.1, the shape the
//! ≤128-byte locator names (a public service endpoint, never a person or a
//! home address -- ADR-012 §3's one-way rule):
//!
//! - `GET {locator}/envelopes/{lease_id}` -- 200 with the raw envelope
//!   bytes (≤ 256 KiB, the ADR's bound), 404 when the mailbox holds none,
//!   410 when the lease is confirmed or terminal (the mailbox deletes at
//!   confirmation/terminal -- ADR-045 §4/§6).
//!
//! An on-chain locator is `http://` only: the envelope's confidentiality and
//! integrity do not come from the transport (HPKE + the commitment check carry
//! them), and an `https://` locator is refused loudly rather than dialled over
//! an implicit TLS default (ADR-048's posture -- no transport default is left
//! to the library). It stays a withheld spec (timeout -> abandonment), never a
//! silent downgrade. An operator's own mailbox may be `https://`, verified
//! against the certificate bundle configured for it and nothing else.
//!
//! **Locator addresses (#300, ADR-045 §4's "public service endpoint").**
//! The tenant writes the locators, so their ADDRESSES are untrusted input
//! too. An on-chain locator is therefore resolved ONCE (through a
//! mockable [`HostResolver`] seam; production is the OS resolver), EVERY
//! answer is checked against the documented non-public table
//! ([`non_public_address_reason`] -- loopback, RFC 1918, link-local incl.
//! `169.254.169.254`, CGNAT, the IPv6 analogues, ...), and the socket
//! then connects to the checked IP, never the hostname: a second,
//! rebound, DNS answer can never reach it (the DNS-rebinding defence).
//! A locator that fails the policy is a SKIPPED CANDIDATE -- named,
//! logged, exactly like a failed fetch -- never a veto: the no-veto loop
//! below stands. Operator-configured mailboxes (`chain.mailboxes`) are
//! exempt (the operator configured them) and are dialled as before, and
//! the dev/E2E opt-in (`chain.allow_non_public_locators_dev`, DEFAULT
//! OFF, loudly warned) lets a local stack dial non-public addresses.
//!
//! **What a delivered spec is.** The envelope's plaintext is the tenant's
//! `spec_bytes`: ADR-045 §2's exact encoded `WorkloadSpec` -- this
//! repository's pinned serialization is `salt(32) ‖ proto3-encoded
//! DeployRequest` (the PR body names the decision and its reasoning; the
//! salt is ADR-045 §2's hiding field, the payload carries every field the
//! Agent acts on). The chain never sees any of it; the on-chain commitment
//! is only the 32-byte [`spec_commitment`](crate::codec::spec_commitment).
//!
//! **Verification, in order (every step a named refusal).**
//!
//! 1. The finalized lease exists, names this Agent, is live (Created or
//!    Active -- the J3 note below), and has not run its term.
//! 2. The `ScheduledLeases` record exists (the on-chain path's capacity
//!    commitment; the handler's check 3 bounds the spec's limits by it).
//! 3. An envelope opens under `info(genesis, lease_id)` -- wrong key, wrong
//!    lease, wrong chain, or tampering all fail here, by construction.
//! 4. `spec_commitment(spec_bytes)` equals the finalized lease's
//!    `resource_hash` -- ADR-045's "the Agent refuses any spec whose hash
//!    does not match the finalized commitment". A mismatch is NOT a veto:
//!    HPKE base mode is unauthenticated (anyone can seal any spec_bytes to
//!    the provider's on-chain key under the public info, and a mailbox
//!    accepts first-write-wins from anyone), so a mismatching envelope at
//!    one locator moves to the NEXT candidate -- the correct envelope at
//!    another locator still gets read (a free, permissionless PUT must not
//!    become a denial of service, the owner review's blocking point). The
//!    attempt settles on a named `Refused` listing every candidate's
//!    failure only when NO candidate delivered a matching spec; the lease
//!    keeps being tracked and the timeout abandons it (fail closed).
//!
//!    The same no-veto rule covers the mailbox answers: a failed open and a
//!    410 ("deleted at confirmation/terminal") are both per-candidate
//!    "nothing usable here" -- only the CHAIN decides a lease is confirmed
//!    or terminal, and the watcher's state guard reads it every cycle.
//!
//! **J3, stated (pull.rs's module doc names the boundary).** Since ADR-045
//! Amendment 2 (issue #337) the push path's check 1 accepts `Created | Active`
//! too: an on-chain-scheduled lease is created `Created` and the PROVIDER
//! activates it itself (`activate_lease`, signed by the Agent after the
//! workload is RUNNING -- submit.rs), no longer the Control Plane's root-key
//! bridge. This module therefore never needed `Active` for the pull path, and
//! the reasoning is the one pull.rs's doc asks the DEPLOY trigger to settle:
//! what authorizes a pull deploy is a FINALIZED `schedule_workload` decision
//! that atomically reserved the provider's capacity and created the lease
//! (ADR-038 §2's atomicity), read at the verified finalized head, naming this
//! Agent, with the spec commitment matching. A `Created`-state on-chain-
//! scheduled lease IS the chain's commitment. The runtime's own confirmation
//! gate agrees (OQ6: Created is confirmable).
//!
//! **Bounds.** Per delivery attempt: one pass over ≤2 on-chain locators +
//! the operator-configured mailboxes, each GET bounded by the HTTP client's
//! timeout and a 256 KiB body cap, finding the spec wrapped in
//! [`DELIVERY_ATTEMPT_TIMEOUT`] (the deploy hook is not: the executor
//! bounds its own steps). Nothing here is durable state: a restart
//! re-discovers from the chain (the watcher's J5 discipline).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use tracing::{info, warn};

use crate::codec::{self, Lease, LeaseState, SchedulingRecord};
use crate::hybridkem::{self, PrivateKey};
use crate::key_change_period::{self as key_period, KeyChange};
use crate::key_change_store::KeyChangeStore;
use crate::previous_keys::PreviousKeys;
use crate::verifier::{ChainError, ChainVerifier};

/// DeployRequest fields this build understands (agent.proto). No must-understand block is
/// supported yet, so every v3 spec (one carrying 17, 18 or 19) is refused.
/// The DeployRequest fields this build supports. Field 17 (image layers, ADR-077) is admitted
/// here, and the spec is then refused in `specdelivery` with a named reason unless the image
/// layers source is on (off by default). Field 18 is the function block (ADR-045 Amendment 5):
/// it is admitted only to the function table. Field 14 (the image signer policy, ADR-052 amendment 2)
/// is admitted here so that `specdelivery` answers it: it refuses every policy unless enforcement is on.
/// Field 19 (the database block, ADR-058) is admitted here for the same reason: `specdelivery` owns
/// the managed database switch and refuses the block with a named reason while the switch is off.
pub const SUPPORTED_DEPLOY_FIELDS: &[u32] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20,
];

/// The ADR-045 §4 size bound on an envelope (256 KiB): a larger answer is
/// refused, never buffered (the mailbox enforces the same bound on Put;
/// the client enforces it again because the mailbox is untrusted).
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;

/// The bound on finding one lease's spec (not on deploying it): a slow or
/// hanging mailbox must not stall the watcher's scan cycle. On expiry the
/// attempt ends as "nothing yet" (loudly logged) and the next cycle retries.
pub const DELIVERY_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-HTTP-request bound (connect + headers + a ≤256 KiB body).
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// A verified spec delivery: everything the deploy hook needs, with the
/// verification already done (this module's job) and the chain-sourced
/// fields the hook must NOT take from the (untrusted-channel) spec body.
#[derive(Debug, Clone)]
pub struct VerifiedSpec {
    /// The lease this spec was delivered for.
    pub lease_id: u64,
    /// The exact `spec_bytes` the tenant committed (salt ‖ payload): the
    /// hook splits the salt and decodes the payload; the commitment check
    /// already ran over these exact bytes.
    pub spec_bytes: Vec<u8>,
    /// The finalized lease (provider, resource_hash, term, state).
    pub lease: Lease,
    /// The finalized `ScheduledLeases` record: the committed capacity the
    /// hook's check 3 bounds the spec's limits by.
    pub scheduled: SchedulingRecord,
    /// `pallet_timestamp::Now` at the finalized head (ms): the wall-clock
    /// anchor for the hook's lease_end estimate (never the Agent's local
    /// clock -- a drifted host clock must not extend or cut a lease).
    pub chain_now_ms: u64,
    /// The finalized head this verification read (number + hash): the
    /// hook's `scheduling_block_hash` audit field and the lease_end
    /// estimate's block anchor.
    pub head_number: u64,
    pub head_hash: [u8; 32],
}

impl VerifiedSpec {
    /// The tenant the workload belongs to: the account that committed this
    /// spec, read from the finalized lease whose `resource_hash` the spec
    /// matches.
    pub fn tenant(&self) -> agent_core::TenantAccount {
        agent_core::TenantAccount::from_committed_lease(self.lease.consumer)
    }
}

/// Why the deploy hook refused a verified spec (PQ18). The kind decides the next try.
///
/// - `Later` is a "come back soon": the Agent is busy, the escrow is not funded yet, or the image
///   layers are still being fetched. Nothing failed, so the lease is tried again after the short
///   fixed wait [`RETRY_FIRST`], and that wait does not grow.
/// - `Failed` is a deploy that went wrong. Each one doubles the wait before the next try (PQ15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployRefusal {
    Later(String),
    Failed(String),
}

impl DeployRefusal {
    /// The reason, for the log.
    pub fn reason(&self) -> &str {
        match self {
            Self::Later(reason) | Self::Failed(reason) => reason,
        }
    }
}

impl std::fmt::Display for DeployRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

/// A plain reason is a failed deploy: every refusal that is not marked "later" counts as one.
impl From<String> for DeployRefusal {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
    }
}

impl From<DeployRefusal> for String {
    fn from(refusal: DeployRefusal) -> Self {
        refusal.reason().to_string()
    }
}

/// The deploy hook: implemented above this crate (agent-api's
/// `specdelivery`), because deploying needs the executor, the proto types
/// and the confirmation queue -- none of which belong in the chain-access
/// layer. Returning `Err` is a named, logged failure; the watcher keeps the
/// lease tracked (the next cycle's dedupe prevents a double deploy).
#[async_trait]
pub trait VerifiedSpecHandler: Send + Sync {
    /// Handles one fully verified spec delivery.
    async fn on_verified_spec(&self, verified: VerifiedSpec) -> Result<(), DeployRefusal>;
    /// The lease is being abandoned at its DeploymentTimeout, so nothing will deploy it (IL7).
    /// A handler gives back what it kept for the lease. The default keeps nothing.
    async fn on_abandoned(&self, _lease_id: u64) {}
    /// The leases the handler holds something for (IL7b): the watcher checks each one and gives back
    /// what an ended lease keeps. The default holds nothing.
    async fn kept_leases(&self) -> Vec<u64> {
        Vec::new()
    }
}

/// Why a delivery attempt produced no deploy. Every variant names itself
/// for the watcher's logging; none is silent.
#[derive(Debug)]
pub enum DeliveryOutcome {
    /// No envelope at any locator yet (404s / unreachable mailboxes): keep
    /// awaiting -- the timeout remains the fail-closed path's owner.
    Nothing,
    /// The verified spec was handed to a deploy task (PQ4): the deploy runs there, whole, and the
    /// lease is retried on a later cycle if that task ends in a refusal.
    Handed,
    /// A deploy of this lease is already in a task, or every task slot is taken: nothing is
    /// fetched or handed off this cycle.
    InFlight,
    /// The lease's last deploy failed and its wait is not over (PQ15): nothing is fetched this cycle.
    Backoff,
    /// A named refusal: NO candidate delivered a matching spec and at least
    /// one produced a mismatching envelope (the reason lists every
    /// candidate's failure), the lease's chain state is terminal/disputed,
    /// or the deploy hook refused. The watcher logs it (once per lease per
    /// class) and keeps the lease tracked until the timeout abandons it.
    Refused(String),
}

/// Issue #300's locator-policy options for [`SpecDelivery`]. The defaults
/// are the production posture: strict (non-public on-chain locators
/// refused) + the OS resolver.
/// What the layer part lookup found for one lease (ADR-077 LY11).
pub enum LayersLookup {
    /// The newest valid, unexpired part.
    Found(crate::image_layers_part::LayersPart),
    /// No part yet: retry.
    Absent,
    /// A held part is invalid for this lease: final.
    Invalid(String),
}

#[derive(Clone, Default)]
pub struct DeliveryOptions {
    /// `chain.allow_non_public_locators_dev` (agent-core): the explicit
    /// dev/E2E opt-in letting on-chain locators name non-public
    /// addresses, loudly warned per dial. DEFAULT OFF -- never set in
    /// production. Operator-configured mailboxes are exempt regardless.
    pub allow_non_public_locators_dev: bool,
    /// The hostname resolver; `None` = [`SystemHostResolver`]. Tests mock
    /// it (the DNS-rebinding test answers "public then private").
    pub resolver: Option<Arc<dyn HostResolver>>,
    /// The PEM certificates that vouch for the operator's `https://`
    /// mailboxes: one bundle for each mailbox, in the same order, or one for
    /// all of them. No other authority is trusted.
    pub operator_ca: Vec<Vec<u8>>,
}

/// How the bounded half of an attempt ended.
enum Fetched {
    /// A verified spec, ready for the deploy hook.
    Verified(Box<VerifiedSpec>),
    /// Nothing to deploy this time.
    Settled(DeliveryOutcome),
}

/// The four ingress slots of one lease as the mailboxes hold them (ADR-069 Amendment 5, section 3a),
/// with the genesis and the lease's consumer the reader needs to check and open them. Frames are
/// not opened here: `ingress_slots::read_slot` does that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressSlotFetch {
    pub genesis: [u8; 32],
    pub consumer: [u8; 32],
    /// The key in force for the consumer at the lease's head: the key that signs the frames (ADR-044 Amendment 10).
    pub signer: [u8; 32],
    /// The replaced keys whose period is open now, or None when the key-change record could not be read
    /// (then no line is ended on the record). A frame may be signed by the key in force or by one of these.
    pub open_keys: Option<Vec<[u8; 32]>>,
    /// Each open replaced key with the Unix second its period ends: a line it opens expires no later.
    pub open_period_ends: Vec<([u8; 32], i64)>,
    pub frames: [Option<Vec<u8>>; 4],
}

/// The Agent's way to the mailboxes named for a lease, shared by spec delivery
/// and the mesh's peer records: one HTTP client, the lease's on-chain locators
/// under the address policy, and the operator's own.
#[derive(Clone)]
pub(crate) struct Mailboxes {
    verifier: Arc<dyn ChainVerifier>,
    operator: Vec<String>,
    http: reqwest::Client,
    /// The client of each `https://` operator mailbox, by its base URL: each
    /// trusts that mailbox's bundle alone.
    https: std::collections::HashMap<String, reqwest::Client>,
    /// #300: the explicit dev/E2E opt-in (DEFAULT OFF) letting on-chain
    /// locators name non-public addresses; operator-configured mailboxes
    /// are exempt regardless.
    allow_non_public_locators_dev: bool,
    /// #300: the hostname resolver (mocked in tests; the OS resolver in
    /// production). On-chain locators are resolved ONCE through it and
    /// dialled at the checked IP.
    resolver: Arc<dyn HostResolver>,
}

impl Mailboxes {
    pub(crate) fn new(
        verifier: Arc<dyn ChainVerifier>,
        operator: &[String],
        options: DeliveryOptions,
    ) -> Result<Self, String> {
        let bundles = &options.operator_ca;
        if bundles.len() > 1 && bundles.len() != operator.len() {
            return Err(format!(
                "{} certificate bundles for {} mailboxes: give one for each, in the same order, \
                 or one for all",
                bundles.len(),
                operator.len()
            ));
        }
        let mut validated = Vec::with_capacity(operator.len());
        let mut https = std::collections::HashMap::new();
        for (index, mailbox) in operator.iter().enumerate() {
            let (base, tls) = validate_operator_mailbox(mailbox)?;
            if tls {
                let bundle = bundles.get(index).or(bundles.first()).ok_or(
                    "an https:// mailbox needs the certificate bundle that vouches for it",
                )?;
                let config = crate::source_operator::tls13_config(bundle)
                    .map_err(|error| format!("mailbox certificate bundle: {error}"))?;
                let client = http_client()
                    .use_preconfigured_tls(config)
                    .build()
                    .map_err(|error| format!("mailbox HTTPS client: {error}"))?;
                https.insert(base.clone(), client);
            }
            validated.push(base);
        }
        let http = http_client()
            .build()
            .map_err(|error| format!("mailbox HTTP client: {error}"))?;
        Ok(Self {
            verifier,
            operator: validated,
            http,
            https,
            allow_non_public_locators_dev: options.allow_non_public_locators_dev,
            resolver: options
                .resolver
                .unwrap_or_else(|| Arc::new(SystemHostResolver)),
        })
    }

    pub(crate) fn verifier(&self) -> &Arc<dyn ChainVerifier> {
        &self.verifier
    }

    /// The operator-configured mailboxes, validated, in the order they were given.
    pub(crate) fn operator_bases(&self) -> &[String] {
        &self.operator
    }

    /// The lease's on-chain `DeliveryLocators` (the `schedule_workload`
    /// `delivery` argument's storage, ADR-045 §4): absent/empty = none.
    /// Each locator is the fixed 128-byte array's ASCII content trimmed at
    /// its trailing NULs, validated like an operator-configured mailbox. A
    /// locator that fails validation is skipped loudly (chain data is
    /// untrusted input like any mailbox answer).
    async fn onchain_locators(&self, lease_id: u64) -> Result<Vec<String>, ChainError> {
        let value = self
            .verifier
            .read_storage_finalized(&codec::delivery_locators_storage_key(lease_id))
            .await?;
        let Some(bytes) = value else {
            return Ok(Vec::new());
        };
        let raw = codec::decode_delivery_locators(&bytes)?;
        let mut locators = Vec::with_capacity(raw.len());
        for locator in raw {
            let trimmed = trim_nul_terminator(&locator);
            match std::str::from_utf8(trimmed) {
                Ok(text) => match validate_mailbox_base(text) {
                    Ok(base) => locators.push(base),
                    Err(reason) => warn!(
                        lease_id,
                        %reason,
                        "on-chain delivery locator refused (a locator names a public service \
                         endpoint; this Agent dials http:// only -- ADR-048's no-implicit-transport-default \
                         posture); skipping it"
                    ),
                },
                Err(error) => warn!(
                    lease_id,
                    %error,
                    "on-chain delivery locator is not UTF-8; skipping it"
                ),
            }
        }
        Ok(locators)
    }

    /// The lease's on-chain locators first (the tenant named them in
    /// schedule_workload), then the operator-configured mailboxes. Each
    /// remembers where it came from (#300).
    pub(crate) async fn named_for(&self, lease_id: u64) -> Result<Vec<Candidate>, ChainError> {
        let mut candidates: Vec<Candidate> = self
            .onchain_locators(lease_id)
            .await?
            .into_iter()
            .map(|base| Candidate {
                base,
                onchain: true,
            })
            .collect();
        candidates.extend(self.operator.iter().cloned().map(|base| Candidate {
            base,
            onchain: false,
        }));
        Ok(candidates)
    }

    /// A request for `path` at `candidate`. An on-chain locator is resolved
    /// once, every answer checked against the non-public policy, and dialled
    /// at the checked IP, never the hostname (the DNS-rebinding defence); the
    /// error is why the policy refused it. Operator-configured mailboxes are
    /// exempt and are dialled by their configured URL.
    pub(crate) async fn request(
        &self,
        candidate: &Candidate,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder, String> {
        if !candidate.onchain {
            let url = format!("{}{path}", candidate.base);
            let client = self.https.get(&candidate.base).unwrap_or(&self.http);
            return Ok(client.request(method, url));
        }
        let target = resolve_locator_target(
            self.resolver.as_ref(),
            self.allow_non_public_locators_dev,
            &candidate.base,
        )
        .await?;
        let url = format!("{}{}{path}", target.base, target.path);
        // The mailbox still sees the URL the tenant named: the dial goes to
        // the checked IP, the header preserves the authority.
        Ok(self
            .http
            .request(method, url)
            .header(reqwest::header::HOST, target.host_header))
    }
}

/// What every mailbox client shares: a bound on one request, and no redirect.
fn http_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(HTTP_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
}

/// The body of a mailbox's answer, or `None` once it passes `limit`: enforced
/// while streaming, since the server is untrusted.
pub(crate) async fn bounded_body(
    response: &mut reqwest::Response,
    limit: usize,
) -> Result<Option<Vec<u8>>, reqwest::Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > limit {
            return Ok(None);
        }
    }
    Ok(Some(body))
}

/// The delivery component: the Agent's mailbox client + envelope opener +
/// commitment verifier. Constructed once per process (agent-cli, pull
/// mode) from the configured [`ChainVerifier`], the Agent's X-Wing seed,
/// the operator-configured mailbox base URLs, and the deploy hook.
pub struct SpecDelivery {
    verifier: Arc<dyn ChainVerifier>,
    private_key: Arc<PrivateKey>,
    previous_keys: PreviousKeys,
    /// ADR-044 Amendment 10: the keys in force and the deliveries applied under them. None keeps the
    /// layer and log-grant parts to the key in force alone.
    key_changes: Option<KeyChangeStore>,
    channel: Mailboxes,
    handler: Arc<dyn VerifiedSpecHandler>,
    /// PQ4: the leases whose deploy runs in a task, from the hand-off until the task ends. A lease is
    /// in here at most once, so it is never deployed twice at a time.
    deploying: Arc<StdMutex<HashSet<u64>>>,
    /// PQ4: the deploy tasks at once. A hand-off without a free slot waits for a later cycle.
    slots: Arc<tokio::sync::Semaphore>,
    /// PQ15: leases whose last deploy failed, with the number of failures and the time of the next try.
    retry_after: Arc<StdMutex<std::collections::HashMap<u64, RetryState>>>,
}

/// PQ4: deploy tasks the watcher runs at once. The Agent's own pull limit (4 pulls) bounds the
/// pulls inside them; this bounds the tasks themselves.
pub const DELIVERY_TASKS: usize = 8;

/// PQ15: the wait before a lease whose deploy failed is tried again: 5 s, doubling, at most 5 min.
pub(crate) const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);
/// PQ18 (coordinator, 24 Dec): the wait before a "come back soon" try grows from [`RETRY_FIRST`] up to this
/// cap. An unfunded escrow costs a chain read per try, and one account can hold several leases.
const RETRY_LATER_MAX: Duration = Duration::from_secs(30);

/// The wait before the next try of a `Later` refusal, after `refusals` of them in a row (1 is the first).
pub(crate) fn later_wait(refusals: u32) -> Duration {
    RETRY_FIRST
        .checked_mul(2u32.saturating_pow(refusals.saturating_sub(1)))
        .unwrap_or(RETRY_LATER_MAX)
        .min(RETRY_LATER_MAX)
}

/// PQ15 and PQ18: what the watcher remembers of a lease whose deploy did not succeed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetryState {
    /// Failed deploys in a row (PQ15). Each doubles the wait, up to `RETRY_MAX`.
    pub(crate) failures: u32,
    /// "Come back soon" refusals in a row (PQ18). Each grows the wait, up to `RETRY_LATER_MAX`.
    pub(crate) refusals: u32,
    /// The first instant the lease is tried again.
    pub(crate) next: tokio::time::Instant,
}

/// Counts one failed attempt of the lease and sets its next try: 5 s, doubling, at most 5 min.
fn note_failure(retries: &StdMutex<std::collections::HashMap<u64, RetryState>>, lease_id: u64) {
    let mut retries = retries.lock().expect("retry lock");
    let failures = retries
        .get(&lease_id)
        .map_or(0, |state| state.failures)
        .saturating_add(1);
    let delay = RETRY_FIRST
        .checked_mul(2u32.saturating_pow(failures - 1))
        .unwrap_or(RETRY_MAX)
        .min(RETRY_MAX);
    retries.insert(
        lease_id,
        RetryState {
            failures,
            refusals: 0,
            next: tokio::time::Instant::now() + delay,
        },
    );
}

/// PQ13/PQ4: a deploy task's hold on its lease and its slot. Dropping it, even by a panic, frees the
/// slot first and then takes the lease out of flight, so a settled lease can always take a slot.
struct InFlight {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    deploying: Arc<StdMutex<HashSet<u64>>>,
    lease_id: u64,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        drop(self.permit.take());
        if let Ok(mut deploying) = self.deploying.lock() {
            deploying.remove(&self.lease_id);
        }
    }
}

/// What one sealed-part fetch found: a valid part, none held, or held parts that do not open or
/// parse for this lease.
enum PartLookup<T> {
    Found(T),
    Absent,
    Invalid(String),
}

impl SpecDelivery {
    /// IL7: the lease is being abandoned at its DeploymentTimeout; the handler gives back what it
    /// kept for it.
    pub async fn abandoned(&self, lease_id: u64) {
        self.handler.on_abandoned(lease_id).await;
    }

    /// The leases the handler holds something for (IL7b).
    pub async fn kept_leases(&self) -> Vec<u64> {
        self.handler.kept_leases().await
    }

    /// Builds the component with the production posture ([`DeliveryOptions::default`]:
    /// strict locator policy + the OS resolver). `mailboxes` are the
    /// operator-configured base URLs (ADR-045 §4: "may also poll
    /// mailboxes its operator configures"); each is validated here
    /// (fail-fast at construction -- a bad config is a startup error,
    /// never a silently-skipped mailbox).
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        private_key: PrivateKey,
        mailboxes: Vec<String>,
        handler: Arc<dyn VerifiedSpecHandler>,
    ) -> Result<Self, String> {
        Self::with_options(
            verifier,
            private_key,
            mailboxes,
            handler,
            DeliveryOptions::default(),
        )
    }

    /// The lease's on-chain `DeliveryLocators`, those that pass validation.
    pub async fn onchain_locators(&self, lease_id: u64) -> Result<Vec<String>, ChainError> {
        self.channel.onchain_locators(lease_id).await
    }

    /// Also opens envelopes sealed to the keys replaced by rotations. The store is
    /// shared with the other holders, so a reload reaches this one too.
    pub fn with_previous_keys(mut self, previous: PreviousKeys) -> Self {
        self.previous_keys = previous;
        self
    }

    /// ADR-044 Amendment 10: the store of the keys in force, which lets a delivery applied under a replaced
    /// key stay valid for its period.
    pub fn with_key_changes(mut self, store: KeyChangeStore) -> Self {
        self.key_changes = Some(store);
        self
    }

    /// Opens with the current key, then with the replaced ones.
    fn open_envelope(
        &self,
        info: &[u8],
        envelope: &[u8],
    ) -> Result<Vec<u8>, hybridkem::HybridKemError> {
        hybridkem::open(&self.private_key, info, envelope).or_else(|error| {
            self.previous_keys
                .current()
                .iter()
                .find_map(|key| hybridkem::open(key, info, envelope).ok())
                .ok_or(error)
        })
    }

    /// Builds the component with explicit [`DeliveryOptions`] (agent-cli
    /// passes the config's `allow_non_public_locators_dev` + the resolver
    /// seam; tests mock the resolver).
    pub fn with_options(
        verifier: Arc<dyn ChainVerifier>,
        private_key: PrivateKey,
        mailboxes: Vec<String>,
        handler: Arc<dyn VerifiedSpecHandler>,
        options: DeliveryOptions,
    ) -> Result<Self, String> {
        Ok(Self {
            channel: Mailboxes::new(verifier.clone(), &mailboxes, options)?,
            verifier,
            private_key: Arc::new(private_key),
            previous_keys: PreviousKeys::default(),
            key_changes: None,
            handler,
            deploying: Arc::new(StdMutex::new(HashSet::new())),
            slots: Arc::new(tokio::sync::Semaphore::new(DELIVERY_TASKS)),
            retry_after: Arc::new(StdMutex::new(std::collections::HashMap::new())),
        })
    }

    /// Whether a deploy of `lease_id` runs in a task now (PQ4).
    pub fn is_deploying(&self, lease_id: u64) -> bool {
        self.deploying
            .lock()
            .expect("deploying lock")
            .contains(&lease_id)
    }

    /// One delivery attempt for `lease_id` (the watcher's awaiting-spec
    /// branch): poll → open → verify → hand to the hook. Every chain read
    /// targets the verified finalized head; every mailbox answer is
    /// untrusted input (bounded, hash-verified).
    pub async fn try_deliver(&self, lease_id: u64) -> Result<DeliveryOutcome, ChainError> {
        // PQ4: a lease whose deploy is in a task is not looked at again until that task ends.
        if self.is_deploying(lease_id) {
            return Ok(DeliveryOutcome::InFlight);
        }
        // PQ15: a lease whose last deploy failed waits for its next try.
        let waiting = self
            .retry_after
            .lock()
            .expect("retry lock")
            .get(&lease_id)
            .is_some_and(|state| tokio::time::Instant::now() < state.next);
        if waiting {
            return Ok(DeliveryOutcome::Backoff);
        }
        let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else {
            return Ok(DeliveryOutcome::InFlight);
        };
        // The bound covers finding the spec only. The deploy hook runs
        // outside it, in its own task (PQ4): an image pull takes longer, and
        // the watcher's pass must not wait for it.
        let fetch =
            tokio::time::timeout(DELIVERY_ATTEMPT_TIMEOUT, self.fetch_verified_spec(lease_id))
                .await;
        let verified = match fetch {
            Ok(Ok(Fetched::Verified(verified))) => *verified,
            Ok(Ok(Fetched::Settled(outcome))) => return Ok(outcome),
            Ok(Err(error)) => return Err(error),
            Err(_elapsed) => {
                warn!(
                    lease_id,
                    timeout_secs = DELIVERY_ATTEMPT_TIMEOUT.as_secs(),
                    "spec delivery attempt timed out (a slow or hanging mailbox); retrying \
                     after a wait"
                );
                // The watcher's pass waits for each attempt, so a mailbox that hangs is not asked at each pass.
                note_failure(&self.retry_after, lease_id);
                return Ok(DeliveryOutcome::Nothing);
            }
        };
        // PQ4: the whole deploy runs in a task, unchanged. The lease counts as settled when the task
        // has ended: a refusal is logged there and the lease is tried again on a later cycle, which
        // the executor's record makes a no-op when the deploy already succeeded.
        self.deploying
            .lock()
            .expect("deploying lock")
            .insert(lease_id);
        let handler = Arc::clone(&self.handler);
        let retry_after = Arc::clone(&self.retry_after);
        let hold = InFlight {
            permit: Some(permit),
            deploying: Arc::clone(&self.deploying),
            lease_id,
        };
        tokio::spawn(async move {
            let result = handler.on_verified_spec(verified).await;
            {
                match &result {
                    Ok(()) => {
                        retry_after.lock().expect("retry lock").remove(&lease_id);
                    }
                    // PQ18: a "come back soon" waits 5 s, then longer, up to 30 s. A busy Agent or
                    // an unfunded escrow is not left waiting for minutes, and is not read every 5 s.
                    Err(DeployRefusal::Later(_)) => {
                        let mut retries = retry_after.lock().expect("retry lock");
                        let mut state = retries.get(&lease_id).copied().unwrap_or(RetryState {
                            failures: 0,
                            refusals: 0,
                            next: tokio::time::Instant::now(),
                        });
                        state.refusals += 1;
                        state.next = tokio::time::Instant::now() + later_wait(state.refusals);
                        retries.insert(lease_id, state);
                    }
                    Err(DeployRefusal::Failed(_)) => note_failure(&retry_after, lease_id),
                }
            }
            // The hold goes last: the slot is free and the lease is out of flight together.
            drop(hold);
            match result {
                Ok(()) => info!(lease_id, "pull watcher: deploy task ended"),
                Err(DeployRefusal::Later(reason)) => info!(
                    lease_id,
                    %reason,
                    "pull watcher: deploy not yet possible (come back soon); the lease is tried \
                     again shortly"
                ),
                Err(DeployRefusal::Failed(reason)) => warn!(
                    lease_id,
                    %reason,
                    "pull watcher: deploy hook refused; the lease stays tracked and is tried again \
                     on a later cycle, after a wait that grows with each failure"
                ),
            }
        });
        Ok(DeliveryOutcome::Handed)
    }

    /// The layers part of a lease, read by the same loop as every other sealed part. `Found` is
    /// the valid part with the latest not_after. `Invalid` means a held part does not open for
    /// this lease or does not parse, and no valid part was found: that is final. A mailbox that
    /// fails to answer is an `Err`, which is retried.
    pub async fn fetch_layers_part(
        &self,
        lease_id: u64,
        this_provider: [u8; 32],
    ) -> Result<LayersLookup, ChainError> {
        let lookup = self
            .fetch_part(
                lease_id,
                this_provider,
                crate::image_layers_part::LAYERS_PATH_SUFFIX,
                "layer",
                |key, genesis, lease, consumer, envelope| {
                    let part = crate::image_layers_part::open_signed(
                        key, genesis, lease, consumer, envelope,
                    )
                    .ok()?;
                    Some((part.not_after_unix, part))
                },
            )
            .await?;
        Ok(match lookup {
            PartLookup::Found(part) => LayersLookup::Found(part),
            PartLookup::Absent => LayersLookup::Absent,
            PartLookup::Invalid(reason) => LayersLookup::Invalid(reason),
        })
    }

    /// The log-grant part of a lease (ADR-068 Amendment 2): the same fetch as the layers part, on
    /// its own route and with its own kind. The frame's not_after must equal the plaintext's.
    pub async fn fetch_log_grant_part(
        &self,
        lease_id: u64,
        this_provider: [u8; 32],
    ) -> Result<Option<(crate::log_grant_part::LogGrantPart, [u8; 32])>, ChainError> {
        let lookup = self
            .fetch_part(
                lease_id,
                this_provider,
                crate::image_layers_part::LOG_GRANT_PATH_SUFFIX,
                "log grant",
                |key, genesis, lease, consumer, envelope| {
                    use crate::image_layers_part::{open_plain, verify_frame_for, LOG_GRANT};
                    let (frame_not_after, sealed) =
                        verify_frame_for(LOG_GRANT, genesis, lease, consumer, envelope).ok()?;
                    let plain = open_plain(LOG_GRANT, key, genesis, lease, &sealed).ok()?;
                    let part = crate::log_grant_part::parse(&plain).ok()?;
                    // SG37: a part is returned only when its grant is this lease's, this genesis and
                    // this Agent's; a part that fails the check is skipped like a forged one.
                    crate::log_grant_part::check_for(
                        &part,
                        *genesis,
                        lease,
                        *consumer,
                        this_provider,
                    )
                    .ok()?;
                    // The key the frame was checked under (the key in force, or a replaced key in its
                    // period) comes back with the part: the log session needs it to end at the period's end.
                    (part.not_after_unix == frame_not_after)
                        .then_some((frame_not_after, (part, *consumer)))
                },
            )
            .await?;
        Ok(match lookup {
            PartLookup::Found(found) => Some(found),
            PartLookup::Absent | PartLookup::Invalid(_) => None,
        })
    }

    /// The candidate loop shared by every kind of sealed part. `open` checks the frame against the
    /// lease's consumer, opens and parses it, and returns its not_after with the part.
    /// The four ingress slots of a lease, each the frame of the newest revision any candidate
    /// mailbox holds (ADR-069 Amendment 5, section 3a). None when the lease is not live here.
    /// The same signed request and bounded read as every other part (fetch_envelope).
    /// Fetches several leases side by side (AW8): at most `INGRESS_LEASE_CONCURRENCY` at a time, each
    /// under `INGRESS_LEASE_LIMIT`. Each lease's result is sent as soon as it is ready, so a lease
    /// that is done (a withdrawal, say) is never held behind a slow one. A lease that cannot finish
    /// is an error for that lease only.
    pub fn fetch_ingress_slots_each(
        self: &Arc<Self>,
        leases: &[u64],
        this_provider: [u8; 32],
        out: tokio::sync::mpsc::UnboundedSender<(
            u64,
            Result<Option<IngressSlotFetch>, ChainError>,
        )>,
    ) {
        let gate = Arc::new(tokio::sync::Semaphore::new(INGRESS_LEASE_CONCURRENCY));
        for &lease in leases {
            let this = Arc::clone(self);
            let gate = Arc::clone(&gate);
            let out = out.clone();
            tokio::spawn(async move {
                let _permit = gate
                    .acquire_owned()
                    .await
                    .expect("the gate is never closed");
                let outcome = match tokio::time::timeout(
                    INGRESS_LEASE_LIMIT,
                    this.fetch_ingress_slots(lease, this_provider),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(ChainError::Rpc(format!(
                        "ingress slots for lease {lease} did not finish in time"
                    ))),
                };
                let _ = out.send((lease, outcome));
            });
        }
    }

    pub async fn fetch_ingress_slots(
        &self,
        lease_id: u64,
        this_provider: [u8; 32],
    ) -> Result<Option<IngressSlotFetch>, ChainError> {
        let genesis = self.verifier.signing_genesis_hash().await?;
        // RW7: a failed read is an error, not "not live": the caller must not close lines on it.
        // The lease and the key in force for its consumer, at one head (ADR-044 Amendment 10).
        let (view, signer) =
            match crate::callerauth_leases::read_lease_and_signer(self.verifier.as_ref(), lease_id)
                .await
                .map_err(|e| ChainError::Rpc(format!("lease read for the ingress slots: {e}")))?
            {
                Some(pair) => pair,
                None => return Ok(None),
            };
        if view.provider != this_provider
            || view.state == agent_core::callerauth::LeaseViewState::Ended
        {
            return Ok(None);
        }
        // The replaced keys whose period is open at the finalized head, each with its end, from one read
        // of the record (ADR-044 Amendment 10).
        let open: Option<Vec<KeyChange>> = match &self.key_changes {
            None => Some(Vec::new()),
            Some(store) => {
                let head = self.verifier.finalized_head().await?.number;
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match store.observe(&view.consumer, &signer, head, now_secs) {
                    Ok(open) => Some(open),
                    Err(reason) => {
                        warn!(lease_id, %reason, "key change record not read; no line is ended on it");
                        None
                    }
                }
            }
        };
        let open_keys: Option<Vec<[u8; 32]>> = open
            .as_ref()
            .map(|open| open.iter().map(|change| change.old_key).collect());
        let open_period_ends: Vec<([u8; 32], i64)> = open
            .iter()
            .flatten()
            .map(|change| {
                let end = change
                    .first_seen_unix
                    .saturating_add(key_period::period_seconds());
                (change.old_key, i64::try_from(end).unwrap_or(i64::MAX))
            })
            .collect();
        let mut signers = vec![signer];
        signers.extend(open_keys.iter().flatten().copied());
        // From here nothing fails the lease: a replaced key's lines end on this answer, whatever the
        // mailboxes do. With no mailbox to ask, the answer has no frame.
        let candidates = match self.channel.named_for(lease_id).await {
            Ok(candidates) => candidates,
            Err(reason) => {
                warn!(lease_id, %reason, "no mailbox could be named for the ingress slots");
                Vec::new()
            }
        };
        let asked_until = tokio::time::Instant::now() + INGRESS_FRAMES_LIMIT;
        // The newest frame of each slot. One of the key in force comes before one of a replaced key,
        // whatever their revisions.
        let mut newest: Vec<Option<RankedFrame>> = vec![None; crate::ingress_slots::SLOTS as usize];
        for slot in 0..crate::ingress_slots::SLOTS {
            let path = format!("/envelopes/{lease_id}/ingress/{slot}");
            for candidate in &candidates {
                let base = &candidate.base;
                // AW8: a mailbox that never answers costs this slot one bounded wait, not the lease.
                // Its name is looked up within that wait.
                let until = asked_until.min(tokio::time::Instant::now() + INGRESS_MAILBOX_LIMIT);
                let fetched = match tokio::time::timeout_at(until, async {
                    let request = self
                        .channel
                        .request(candidate, reqwest::Method::GET, &path)
                        .await
                        .map_err(|reason| format!("locator refused: {reason}"))?;
                    self.fetch_envelope(base, &path, request)
                        .await
                        .map_err(|error| error.to_string())
                })
                .await
                {
                    Ok(Ok(fetched)) => fetched,
                    Ok(Err(reason)) => {
                        warn!(lease_id, slot, locator = %base, %reason, "ingress slot not read; skipped");
                        continue;
                    }
                    Err(_) => {
                        warn!(lease_id, slot, locator = %base, "ingress slot mailbox did not answer in time; skipped");
                        continue;
                    }
                };
                match fetched {
                    Fetch::Envelope(frame) => {
                        // RW6: a frame counts only once its signature checks out for this lease
                        // and slot; then the newest of the checked frames is kept.
                        // Under the key in force, or under a replaced key whose period is open.
                        let rank = match signers.iter().find_map(|key| {
                            crate::ingress_slots::verify_frame(
                                &frame, key, &genesis, lease_id, slot,
                            )
                            .ok()
                            .map(|f| (*key == signer, f.revision))
                        }) {
                            Some(rank) => rank,
                            None => {
                                warn!(lease_id, slot, locator = %base, "ingress slot frame refused; skipped");
                                continue;
                            }
                        };
                        let held = &mut newest[slot as usize];
                        if held.as_ref().is_none_or(|(r, _)| rank > *r) {
                            *held = Some((rank, frame));
                        }
                    }
                    Fetch::None | Fetch::Gone => {}
                    Fetch::Unusable(reason) => {
                        warn!(lease_id, slot, locator = %base, %reason, "ingress slot unusable; skipped");
                    }
                }
            }
        }
        let frames: Vec<Option<Vec<u8>>> = newest.into_iter().map(|f| f.map(|(_, b)| b)).collect();
        let frames: [Option<Vec<u8>>; 4] = frames
            .try_into()
            .expect("SLOTS is 4, so the vector has four entries");
        Ok(Some(IngressSlotFetch {
            genesis,
            consumer: view.consumer,
            signer,
            open_keys,
            open_period_ends,
            frames,
        }))
    }

    async fn fetch_part<T>(
        &self,
        lease_id: u64,
        this_provider: [u8; 32],
        suffix: &str,
        what: &str,
        open: impl Fn(
            &crate::hybridkem::PrivateKey,
            &[u8; 32],
            u64,
            &[u8; 32],
            &[u8],
        ) -> Option<(u64, T)>,
    ) -> Result<PartLookup<T>, ChainError> {
        let genesis = self.verifier.signing_genesis_hash().await?;
        // LY1: the part is signed by the lease's recorded consumer, so that key is read first.
        // Without a finalized lease there is no key to check against, and no part is used.
        // LY10: the lease must be live (Created or Active) and assigned to this Agent at the same
        // head as the consumer is read. An ended lease or another provider's has no part for us.
        // ADR-044 Amendment 10: the key in force for the consumer is read at the same finalized head as the lease.
        let (view, signer) =
            match crate::callerauth_leases::read_lease_and_signer(self.verifier.as_ref(), lease_id)
                .await
            {
                Ok(Some(pair)) => pair,
                Ok(None) | Err(_) => {
                    warn!(
                        lease_id,
                        "no finalized lease to check the {what} part against"
                    );
                    return Ok(PartLookup::Absent);
                }
            };
        if view.provider != this_provider
            || view.state == agent_core::callerauth::LeaseViewState::Ended
        {
            warn!(
                lease_id,
                "the lease is ended or not this Agent's; no {what} part"
            );
            return Ok(PartLookup::Absent);
        }
        let consumer = signer;
        let account = view.consumer;
        // The periods of the replaced keys still open. A failed store read or write opens none and records
        // nothing, so the key in force alone decides, which is the fail-closed side.
        let old_changes: Vec<KeyChange> = match &self.key_changes {
            Some(store) => {
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let head = self.verifier.finalized_head().await?.number;
                match store.observe(&account, &signer, head, now_secs) {
                    Ok(open) => open,
                    Err(reason) => {
                        warn!(lease_id, %reason, "key change record not read; {what} uses the key in force only");
                        Vec::new()
                    }
                }
            }
            None => Vec::new(),
        };
        let candidates = self.channel.named_for(lease_id).await?;
        let path = format!("/envelopes/{lease_id}/{suffix}");
        // LY9: every candidate is asked, and the valid part with the latest not_after wins. A part
        // whose not_after has passed never counts, so an old part cannot hide a renewed one. A part of the
        // key in force comes before one of a replaced key, whatever their not_after.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut newest: Option<((bool, u64), T)> = None;
        let mut invalid: Option<String> = None;
        for candidate in &candidates {
            let base = &candidate.base;
            let request = match self
                .channel
                .request(candidate, reqwest::Method::GET, &path)
                .await
            {
                Ok(request) => request,
                Err(reason) => {
                    warn!(lease_id, locator = %base, %reason, "{what} part locator refused; skipped");
                    continue;
                }
            };
            match self.fetch_envelope(base, &path, request).await? {
                Fetch::Envelope(envelope) => {
                    let previous = self.previous_keys.current();
                    let opened = std::iter::once(&*self.private_key)
                        .chain(previous.iter())
                        .find_map(|key| open(key, &genesis, lease_id, &consumer, &envelope))
                        .map(|opened| (opened, true));
                    // A part applied under a replaced key is accepted only inside its period, and only when
                    // its digest was recorded before the change (ADR-044 Amendment 10).
                    let opened = opened.or_else(|| {
                        open_under_replaced(&old_changes, &envelope, |old_key| {
                            std::iter::once(&*self.private_key)
                                .chain(previous.iter())
                                .find_map(|key| open(key, &genesis, lease_id, old_key, &envelope))
                        })
                        .map(|opened| (opened, false))
                    });
                    match opened {
                        Some(((not_after, part), current)) if not_after > now => {
                            if current {
                                if let Some(store) = &self.key_changes {
                                    // Recorded before it is used: if the record cannot be written, the part is not used.
                                    if let Err(reason) =
                                        store.record_applied(&account, &signer, &envelope)
                                    {
                                        warn!(lease_id, locator = %base, %reason, "{what} part not recorded; skipped");
                                        invalid.get_or_insert_with(|| {
                                            format!(
                                                "the {what} part could not be recorded: {reason}"
                                            )
                                        });
                                        continue;
                                    }
                                }
                            }
                            let rank = (current, not_after);
                            if newest.as_ref().is_none_or(|(held, _)| rank > *held) {
                                newest = Some((rank, part));
                            }
                        }
                        Some(_) => {
                            warn!(lease_id, locator = %base, "{what} part has expired; skipped")
                        }
                        None => {
                            warn!(
                                lease_id,
                                locator = %base,
                                "{what} part does not open for this lease; trying the next candidate"
                            );
                            invalid.get_or_insert_with(|| {
                                format!("the {what} part does not open for this lease")
                            });
                        }
                    }
                }
                Fetch::None | Fetch::Gone => {}
                Fetch::Unusable(reason) => {
                    warn!(lease_id, locator = %base, %reason, "{what} part unusable; skipped");
                    invalid.get_or_insert_with(|| format!("the {what} part is unusable: {reason}"));
                }
            }
        }
        Ok(match (newest, invalid) {
            (Some((_, part)), _) => PartLookup::Found(part),
            (None, Some(reason)) => PartLookup::Invalid(reason),
            (None, None) => PartLookup::Absent,
        })
    }

    async fn fetch_verified_spec(&self, lease_id: u64) -> Result<Fetched, ChainError> {
        // -- 1. The finalized lease: exists, live, term not run. (The
        // provider check ran in the watcher's discovery; re-reading the
        // lease here is for resource_hash + term + state.)
        let head = self.verifier.finalized_head().await?;
        let lease = match self.verifier.read_lease(lease_id).await? {
            Some(lease) => lease,
            None => {
                // Removed between discovery and this read (an abandonment
                // landed): nothing to deliver for.
                return Ok(Fetched::Settled(DeliveryOutcome::Nothing));
            }
        };
        if !matches!(lease.state, LeaseState::Created | LeaseState::Active) {
            return Ok(Fetched::Settled(DeliveryOutcome::Refused(format!(
                "lease is {:?} (terminal or disputed): no spec delivery",
                lease.state
            ))));
        }
        if head.number >= u64::from(lease.end) {
            return Ok(Fetched::Settled(DeliveryOutcome::Refused(format!(
                "lease term ran (head {} >= end {}): no spec delivery",
                head.number, lease.end
            ))));
        }

        // -- 2. The ScheduledLeases record: the on-chain path's capacity
        // commitment (the hook's check 3 bounds the spec by it).
        let scheduled = match self.verifier.read_scheduled(lease_id).await? {
            Some(record) => record,
            None => {
                return Ok(Fetched::Settled(DeliveryOutcome::Refused(
                    "ScheduledLeases record gone (abandoned?): no spec delivery".into(),
                )));
            }
        };

        // -- 3. The locators: the lease's on-chain ones, then the operator's.
        let candidates = self.channel.named_for(lease_id).await?;
        if candidates.is_empty() {
            // No locator anywhere: the spec cannot arrive through a
            // channel this Agent knows -- the timeout owns the fail-closed
            // path. Nothing to poll (and nothing logged per cycle: the
            // watcher's awaiting-spec log already names the lease).
            return Ok(Fetched::Settled(DeliveryOutcome::Nothing));
        }

        let genesis = self.verifier.signing_genesis_hash().await?;
        let info = hybridkem::envelope_info(&genesis, lease_id);

        // The candidate loop, with the owner-review's no-veto semantics
        // (ADR-045 §4: "its only power is to withhold" -- a channel must
        // not be able to veto the OTHERS):
        //
        // - a failed open moves to the next candidate;
        // - a SPEC HASH MISMATCH moves to the next candidate (HPKE base
        //   mode is unauthenticated: anyone can seal any spec_bytes to
        //   the provider's on-chain key under the public info, and the
        //   mailbox accepts first-write-wins from anyone -- so a
        //   mismatching envelope at one locator is exactly the free,
        //   permissionless DoS this loop must survive: the correct
        //   envelope at the NEXT locator still gets read);
        // - a 410 (Gone) is a PER-MAILBOX "nothing here", never a
        //   lease-wide stop (only the chain decides a lease is confirmed
        //   or terminal -- the watcher's state guard reads it);
        // - the loop settles on `Refused` only when NO candidate
        //   delivered a matching spec AND at least one candidate
        //   produced a mismatching envelope, listing every candidate's
        //   failure; pure absence (404/Gone/unreachable everywhere) is
        //   `Nothing` -- the withholding state the timeout owns.
        let mut failures: Vec<String> = Vec::new();
        let mut saw_mismatch = false;
        for candidate in &candidates {
            let base = &candidate.base;
            // A refused locator is a SKIPPED CANDIDATE (exactly like a
            // failed fetch: named, logged, next candidate) -- never a veto
            // (the no-veto loop above stands).
            let path = format!("/envelopes/{lease_id}");
            let request = match self
                .channel
                .request(candidate, reqwest::Method::GET, &path)
                .await
            {
                Ok(request) => request,
                Err(reason) => {
                    warn!(
                        lease_id,
                        locator = %base,
                        %reason,
                        "on-chain delivery locator refused by the address policy (#300); \
                         skipping it (a refused locator is a skipped candidate, never a veto)"
                    );
                    failures.push(format!("{base}: {reason}"));
                    continue;
                }
            };
            match self.fetch_envelope(base, &path, request).await? {
                Fetch::Envelope(envelope) => {
                    // -- 4. Open: wrong key / lease / chain / tampering all
                    // fail here, by construction (the AEAD + the bound
                    // info). A failure moves to the next locator (the
                    // envelope at THIS locator is corrupt or foreign); the
                    // tenant seals the same spec_bytes to every locator, so
                    // a second locator carrying a different envelope is
                    // itself suspicious -- and every candidate is verified
                    // identically, so nothing is trusted by order.
                    let spec_bytes = match self.open_envelope(&info, &envelope) {
                        Ok(spec_bytes) => spec_bytes,
                        Err(error) => {
                            warn!(
                                lease_id,
                                %error,
                                mailbox = %base,
                                "spec envelope failed to open (wrong key, wrong lease/chain \
                                 context, or tampering); trying the next locator"
                            );
                            failures.push(format!("{base}: envelope failed to open ({error})"));
                            continue;
                        }
                    };

                    // -- 5. The commitment check: ADR-045's "the Agent
                    // refuses any spec whose hash does not match the
                    // finalized commitment". A mismatch is NOT a veto: it
                    // moves to the next candidate (the no-veto semantics
                    // above), and the loop settles on Refused only when no
                    // candidate delivered a matching spec.
                    // ADR-045 Amendment 6: the commitment's domain comes from the spec's own fields,
                    // and a v3 spec this build does not fully support is refused before the compare.
                    let admitted = codec::admit_spec_fields(&spec_bytes, SUPPORTED_DEPLOY_FIELDS);
                    let computed = match admitted.and_then(|()| codec::spec_commitment(&spec_bytes))
                    {
                        Ok(hash) => hash,
                        Err(reason) => {
                            failures.push(format!("{base}: spec refused: {reason}"));
                            saw_mismatch = true;
                            continue;
                        }
                    };
                    if computed != lease.resource_hash {
                        warn!(
                            lease_id,
                            mailbox = %base,
                            computed = %hex::encode(computed),
                            committed = %hex::encode(lease.resource_hash),
                            "SPEC HASH MISMATCH at this locator (the envelope opened but the \
                             spec does not match the finalized commitment -- an attacker-sealed \
                             or corrupt delivery); trying the next locator"
                        );
                        failures.push(format!(
                            "{base}: SPEC HASH MISMATCH (spec_commitment {} != the finalized \
                             lease's resource_hash {})",
                            hex::encode(computed),
                            hex::encode(lease.resource_hash),
                        ));
                        saw_mismatch = true;
                        continue;
                    }

                    // -- 6. The chain clock + head: the hook's lease_end
                    // anchor and audit field (chain facts, never the host
                    // clock or the spec body).
                    let chain_now_ms = self.chain_now_ms().await?;
                    let verified = VerifiedSpec {
                        lease_id,
                        spec_bytes,
                        lease: lease.clone(),
                        scheduled: scheduled.clone(),
                        chain_now_ms,
                        head_number: head.number,
                        head_hash: head.hash,
                    };
                    info!(
                        lease_id,
                        spec_bytes = verified.spec_bytes.len(),
                        "spec delivered and verified: envelope opened under the bound info, \
                         spec_commitment matches the finalized lease's resource_hash"
                    );
                    return Ok(Fetched::Verified(Box::new(verified)));
                }
                Fetch::None => continue,
                Fetch::Gone => {
                    // The mailbox reports the lease confirmed or terminal
                    // (it deletes at confirmation/terminal -- ADR-045
                    // §4). That is a PER-MAILBOX "nothing here": the other
                    // candidates still get polled. Only the chain decides a
                    // lease is confirmed or terminal, and the watcher's
                    // state guard reads it every cycle -- a hostile or
                    // buggy mailbox answering 410 must not suppress the
                    // others (the owner review's second veto).
                    info!(
                        lease_id,
                        mailbox = %base,
                        "mailbox reports the lease confirmed or terminal (envelope deleted); \
                         nothing held HERE -- trying the next locator (the lease-level \
                         decision belongs to the chain, read by the watcher's state guard)"
                    );
                }
                Fetch::Unusable(reason) => {
                    warn!(
                        lease_id,
                        mailbox = %base,
                        %reason,
                        "mailbox answer unusable; trying the next locator"
                    );
                    failures.push(format!("{base}: {reason}"));
                    continue;
                }
            }
        }

        // The loop settled without a matching spec: a mismatch anywhere is
        // the named refusal (it enumerates EVERY candidate's failure -- the
        // owner review's audit requirement); pure absence everywhere is the
        // withholding state the timeout owns.
        if saw_mismatch {
            return Ok(Fetched::Settled(DeliveryOutcome::Refused(format!(
                "no candidate delivered a matching spec; per-candidate failures: {} -- \
                 refusing (the lease stays tracked until the DeploymentTimeout abandons it)",
                failures.join("; ")
            ))));
        }
        Ok(Fetched::Settled(DeliveryOutcome::Nothing))
    }

    /// One mailbox's answer for this lease, from its `request` for `path`.
    async fn fetch_envelope(
        &self,
        base: &str,
        path: &str,
        request: reqwest::RequestBuilder,
    ) -> Result<Fetch, ChainError> {
        let mut response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                // A transport failure is NOT a chain error and not a refusal
                // of the lease: the mailbox is unreachable. Surfaced as
                // Unusable so the caller tries the next locator (logged
                // loudly there); a withheld spec is the timeout's business.
                return Ok(Fetch::Unusable(format!("mailbox unreachable: {error}")));
            }
        };
        match response.status().as_u16() {
            200 => {
                let body = match bounded_body(&mut response, MAX_ENVELOPE_BYTES).await {
                    Ok(Some(body)) => body,
                    Ok(None) => {
                        return Ok(Fetch::Unusable(format!(
                            "envelope exceeds the {}-byte bound (ADR-045 §4)",
                            MAX_ENVELOPE_BYTES
                        )));
                    }
                    Err(error) => {
                        return Ok(Fetch::Unusable(format!(
                            "mailbox {base}: body read failed: {error}"
                        )));
                    }
                };
                if body.len() < hybridkem::ENCAPSULATION_LEN + hybridkem::TAG_LEN {
                    return Ok(Fetch::Unusable(format!(
                        "envelope too short: {} bytes",
                        body.len()
                    )));
                }
                Ok(Fetch::Envelope(body))
            }
            404 => Ok(Fetch::None),
            410 => Ok(Fetch::Gone),
            other => Ok(Fetch::Unusable(format!(
                "mailbox answered HTTP {other} for {base}{path}"
            ))),
        }
    }

    /// `pallet_timestamp::Now` at the finalized head: the chain's own clock
    /// (ms), the hook's lease_end anchor. Absent (a chain without
    /// pallet_timestamp -- not this runtime) is a refusal, never a fall
    /// back to the host clock.
    async fn chain_now_ms(&self) -> Result<u64, ChainError> {
        let value = self
            .verifier
            .read_storage_finalized(&codec::timestamp_now_storage_key())
            .await?;
        match value {
            Some(bytes) => Ok(codec::decode_timestamp_now(&bytes)?),
            None => Err(ChainError::Decode(codec::CodecError::Truncated(
                "Timestamp::Now has no value at the finalized head".into(),
            ))),
        }
    }
}

/// A delivery candidate and where it came from (#300): on-chain locators
/// (tenant-named) go through the address policy + resolve-once-dial-the-
/// IP; operator-configured mailboxes are exempt and dial as before.
pub(crate) struct Candidate {
    pub(crate) base: String,
    pub(crate) onchain: bool,
}

/// What one mailbox GET concluded.
enum Fetch {
    /// 200: the raw envelope bytes (within the bound).
    Envelope(Vec<u8>),
    /// 404: nothing held for this lease (yet).
    None,
    /// 410: the mailbox deleted the envelope (lease confirmed or terminal).
    Gone,
    /// Any other answer: an unusable response, named and logged.
    Unusable(String),
}

/// The named non-public address classes an on-chain delivery locator must
/// not name or resolve to (issue #300, enforcing ADR-045 §4's "A locator
/// names a public service endpoint, never a person or a home address").
///
/// The list is the "not globally routable" closure, decided and drawn
/// here (the issue asked for the line to be stated):
///
/// | Class | Ranges |
/// |---|---|
/// | "This host" on any network (RFC 1122) | `0.0.0.0/8` |
/// | RFC 1918 private | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
/// | Carrier-grade NAT (RFC 6598) | `100.64.0.0/10` |
/// | Loopback | `127.0.0.0/8`, `::1/128` |
/// | Link-local (incl. `169.254.169.254`, the cloud metadata address) | `169.254.0.0/16`, `fe80::/10` |
/// | IETF protocol assignments | `192.0.0.0/24` |
/// | Documentation (RFC 5737 / RFC 3849) | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20` |
/// | Benchmarking (RFC 2544) | `198.18.0.0/15` |
/// | Deprecated site-local (RFC 3879) | `fec0::/10` |
/// | Multicast / reserved / broadcast | `224.0.0.0/4`, `240.0.0.0/4` (incl. `255.255.255.255`), `ff00::/8` |
/// | Unspecified | `::/128` |
/// | Unique-local addresses (ULA) | `fc00::/7` |
/// | NAT64 local-use (RFC 8215) | `64:ff9b:1::/48` |
/// | Tunnelled IPv4 (6to4, Teredo) | `2002::/16`, `2001::/32`: the IPv4 reached is inside and may be a private one |
/// | Deprecated IPv4-compatible (RFC 4291) | the `::/96` remainder (after `::`, `::1`, mapped) -- refused outright: obsolete format, stack-dependent routing, no legitimate mailbox uses it |
/// | IPv4-mapped / NAT64-translated | `::ffff:0:0/96`, `64:ff9b::/96` -- the embedded v4 address is checked against the v4 rows (a mapped PUBLIC address stays public) |
///
/// Everything else is treated as globally reachable. The check is strict
/// in one direction, stated here because the caller relies on it: a
/// hostname whose answers include ANY non-public address is refused in
/// full (an attacker's DNS answering with a public/private mix gains
/// nothing), and the Agent then dials the FIRST resolved IP -- never the
/// hostname (the DNS-rebinding defence: the answer is checked once, at
/// resolve time, and the checked IP is what the socket connects to).
pub fn non_public_address_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => non_public_v4_reason(v4),
        IpAddr::V6(v6) => non_public_v6_reason(v6),
    }
}

/// The IPv4 rows of [`non_public_address_reason`].
fn non_public_v4_reason(ip: Ipv4Addr) -> Option<&'static str> {
    let addr = u32::from(ip);
    let in4 = |prefix: u32, bits: u8| {
        let mask = u32::MAX << (32 - u32::from(bits));
        addr & mask == prefix & mask
    };
    if in4(0x0000_0000, 8) {
        return Some("0.0.0.0/8 (this host, RFC 1122)");
    }
    if in4(0x0A00_0000, 8) {
        return Some("10.0.0.0/8 (RFC 1918 private)");
    }
    if in4(0x6440_0000, 10) {
        return Some("100.64.0.0/10 (RFC 6598 carrier-grade NAT)");
    }
    if in4(0x7F00_0000, 8) {
        return Some("127.0.0.0/8 (loopback)");
    }
    if in4(0xA9FE_0000, 16) {
        return Some("169.254.0.0/16 (link-local, incl. 169.254.169.254 cloud metadata)");
    }
    if in4(0xAC10_0000, 12) {
        return Some("172.16.0.0/12 (RFC 1918 private)");
    }
    if in4(0xC000_0000, 24) {
        return Some("192.0.0.0/24 (IETF protocol assignments)");
    }
    if in4(0xC000_0200, 24) {
        return Some("192.0.2.0/24 (RFC 5737 TEST-NET-1 documentation)");
    }
    if in4(0xC0A8_0000, 16) {
        return Some("192.168.0.0/16 (RFC 1918 private)");
    }
    if in4(0xC612_0000, 15) {
        return Some("198.18.0.0/15 (RFC 2544 benchmarking)");
    }
    if in4(0xC633_6400, 24) {
        return Some("198.51.100.0/24 (RFC 5737 TEST-NET-2 documentation)");
    }
    if in4(0xCB00_7100, 24) {
        return Some("203.0.113.0/24 (RFC 5737 TEST-NET-3 documentation)");
    }
    if in4(0xE000_0000, 4) {
        return Some("224.0.0.0/4 (multicast)");
    }
    if in4(0xF000_0000, 4) {
        return Some("240.0.0.0/4 (reserved, incl. 255.255.255.255 broadcast)");
    }
    None
}

/// The IPv6 rows of [`non_public_address_reason`]. The mapped and
/// translated ranges delegate to the v4 rows: such an address is as
/// (non-)public as the v4 address embedded in its low 32 bits.
fn non_public_v6_reason(ip: Ipv6Addr) -> Option<&'static str> {
    let mut buf = [0u8; 16];
    for (i, group) in ip.segments().iter().enumerate() {
        buf[i * 2..i * 2 + 2].copy_from_slice(&group.to_be_bytes());
    }
    let addr = u128::from_be_bytes(buf);
    let in6 = |prefix: u128, bits: u8| {
        let mask = u128::MAX << (128 - u32::from(bits));
        addr & mask == prefix & mask
    };
    // The embedded-v4 delegation, shared by the mapped and translated
    // ranges (the low 32 bits ARE the v4 address in both shapes).
    let embedded_v4 = || non_public_v4_reason(Ipv4Addr::from((addr & 0xFFFF_FFFF) as u32));
    if in6(0, 128) {
        return Some("::/128 (unspecified)");
    }
    if in6(1, 128) {
        return Some("::1/128 (loopback)");
    }
    if in6(0x0000_0000_0000_0000_0000_FFFF_0000_0000, 96) {
        return embedded_v4();
    }
    // The deprecated IPv4-compatible `::/96` remainder (::a.b.c.d, after
    // ::/::1/mapped): an obsolete format (RFC 4291) with stack-dependent
    // routing -- refused outright, not delegated (no legitimate mailbox
    // uses it; the mapped and translated forms below ARE real
    // reachability vectors, so they delegate to the embedded v4).
    if in6(0, 96) {
        return Some("::/96 remainder (deprecated IPv4-compatible address, RFC 4291)");
    }
    if in6(0x0064_FF9B_0001_0000_0000_0000_0000_0000, 48) {
        return Some("64:ff9b:1::/48 (RFC 8215 NAT64 local-use)");
    }
    if in6(0x0064_FF9B_0000_0000_0000_0000_0000_0000, 96) {
        return embedded_v4();
    }
    if in6(0xFF00_0000_0000_0000_0000_0000_0000_0000, 8) {
        return Some("ff00::/8 (multicast)");
    }
    if in6(0xFC00_0000_0000_0000_0000_0000_0000_0000, 7) {
        return Some("fc00::/7 (unique-local address)");
    }
    if in6(0xFE80_0000_0000_0000_0000_0000_0000_0000, 10) {
        return Some("fe80::/10 (link-local)");
    }
    if in6(0xFEC0_0000_0000_0000_0000_0000_0000_0000, 10) {
        return Some("fec0::/10 (deprecated site-local, RFC 3879)");
    }
    if in6(0x2001_0DB8_0000_0000_0000_0000_0000_0000, 32) {
        return Some("2001:db8::/32 (RFC 3849 documentation)");
    }
    if in6(0x2002_0000_0000_0000_0000_0000_0000_0000, 16) {
        return Some("2002::/16 (6to4, RFC 3056)");
    }
    if in6(0x2001_0000_0000_0000_0000_0000_0000_0000, 32) {
        return Some("2001::/32 (Teredo, RFC 4380)");
    }
    if in6(0x3FFF_0000_0000_0000_0000_0000_0000_0000, 20) {
        return Some("3fff::/20 (RFC 9637 documentation)");
    }
    None
}

/// Resolves a locator hostname to the addresses the resolver answers with
/// (the DNS half of #300's "resolve once, check every answer, dial the
/// checked IP" rule). A trait so the DNS-rebinding test can mock it;
/// production is [`SystemHostResolver`].
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// One lookup of `host` (no cache, no retry): every address the
    /// resolver answers with, in its order. An error (or an empty list)
    /// is a refusal the candidate loop names and skips.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String>;
}

/// The production resolver: the OS resolver via tokio's `lookup_host` --
/// the same resolution reqwest would perform, except the Agent performs
/// it ONCE, checks every answer, and dials the checked IP, so a second
/// (rebound) answer can never reach the socket.
pub struct SystemHostResolver;

#[async_trait]
impl HostResolver for SystemHostResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        tokio::net::lookup_host((host, port))
            .await
            .map(|addresses| addresses.map(|socket| socket.ip()).collect())
            .map_err(|error| format!("locator hostname {host} did not resolve: {error}"))
    }
}

/// Where a checked on-chain locator is actually dialled: the resolved IP,
/// never the hostname (#300's DNS-rebinding defence). The locator's
/// original authority rides along as the HTTP `Host` header (so the
/// mailbox still sees the URL the tenant named), and its path prefix (a
/// base may carry one) is preserved in the URL.
#[derive(Debug, Clone)]
pub(crate) struct DialTarget {
    /// `http://ip:port` (IPv6 bracketed): the URL origin the socket
    /// connects to -- the checked IP, verbatim.
    pub(crate) base: String,
    /// The locator's path prefix ("" when none): kept between the origin
    /// and `/envelopes/{id}` exactly as the configured URL carried it.
    pub(crate) path: String,
    /// The locator's original authority (`host` or `host:port`): the
    /// `Host` header of the GET.
    pub(crate) host_header: String,
}

/// Resolves + policy-checks one on-chain locator and returns its dial
/// target. A free function (not a method) so the rebinding and opt-in
/// tests drive it with a mock resolver and no chain: every answer is
/// checked against [`non_public_address_reason`] (ANY non-public answer
/// refuses the locator in full), and the FIRST answer is what gets
/// dialled -- the hostname is never handed to the HTTP client, so a
/// second, rebound, DNS answer can never reach the socket.
pub(crate) async fn resolve_locator_target(
    resolver: &dyn HostResolver,
    allow_non_public_locators_dev: bool,
    base: &str,
) -> Result<DialTarget, String> {
    let (authority, path) = authority_and_path(base)?;
    let (host, port) = split_host_port(authority)?;
    // A literal IP names itself: no DNS, the policy applies directly.
    if let Ok(ip) = host.parse::<IpAddr>() {
        check_locator_address(ip, base, allow_non_public_locators_dev)?;
        return Ok(DialTarget {
            base: ip_dial_base(ip, port),
            path: path.to_string(),
            host_header: authority.to_string(),
        });
    }
    let addresses = resolver.resolve(&host, port).await?;
    if addresses.is_empty() {
        return Err(format!("locator {base} resolved to no address"));
    }
    // EVERY answer is checked: an attacker's DNS answering with a
    // public/private mix gains nothing.
    for ip in &addresses {
        check_locator_address(*ip, base, allow_non_public_locators_dev)?;
    }
    Ok(DialTarget {
        base: ip_dial_base(addresses[0], port),
        path: path.to_string(),
        host_header: authority.to_string(),
    })
}

/// The policy for one resolved address: refused (named) when non-public
/// and the dev opt-in is off; allowed WITH A LOUD WARN when the opt-in is
/// on (#300: dev/E2E stacks only, never production).
fn check_locator_address(
    ip: IpAddr,
    base: &str,
    allow_non_public_locators_dev: bool,
) -> Result<(), String> {
    match non_public_address_reason(ip) {
        Some(reason) if !allow_non_public_locators_dev => Err(format!(
            "locator {base} names/resolves to a non-public address {ip} ({reason}); on-chain \
             locators must name a public service endpoint (ADR-045 §4, #300) -- a dev/E2E stack \
             opts in with chain.allow_non_public_locators_dev"
        )),
        Some(reason) => {
            warn!(
                %ip,
                %reason,
                locator = %base,
                "allow_non_public_locators_dev is set: dialling a NON-PUBLIC locator address \
                 -- dev/E2E opt-in only, never in production"
            );
            Ok(())
        }
        None => Ok(()),
    }
}

/// The dial origin for a checked IP: `http://ip:port`, IPv6 bracketed
/// (the URL form RFC 3986 requires for v6 literals).
fn ip_dial_base(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V6(ip) => format!("http://[{ip}]:{port}"),
        IpAddr::V4(ip) => format!("http://{ip}:{port}"),
    }
}

/// The authority + path of a validated base URL: the `http://` prefix
/// stripped, split at the first `/`. A base may carry a path prefix (the
/// authority is what gets resolved and dialled; the path is preserved in
/// the dialled URL exactly as the configured URL carried it).
fn authority_and_path(base: &str) -> Result<(&str, &str), String> {
    let rest =
        stripped_scheme(base).ok_or_else(|| format!("locator {base} is not an http:// URL"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(format!("locator {base} has no host"));
    }
    Ok((authority, path))
}

/// Splits an authority (`host`, `host:port`, `[v6]`, `[v6]:port`) into
/// its host and port (default 80). A malformed authority is a refusal,
/// never a guess.
fn split_host_port(authority: &str) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| format!("malformed IPv6 authority {authority:?} (no ']')"))?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = match tail.strip_prefix(':') {
            Some(port) => port
                .parse::<u16>()
                .map_err(|_| format!("malformed port in authority {authority:?}"))?,
            None if tail.is_empty() => 80,
            _ => return Err(format!("malformed IPv6 authority {authority:?}")),
        };
        if host.is_empty() || host.parse::<Ipv6Addr>().is_err() {
            return Err(format!("malformed IPv6 authority {authority:?}"));
        }
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => Ok((
            host.to_string(),
            port.parse::<u16>()
                .map_err(|_| format!("malformed port in authority {authority:?}"))?,
        )),
        // No port: the whole authority is the host. A bare `:port` or an
        // empty host stays as-is and the resolver/DNS refuses it loudly
        // (fail closed).
        _ => Ok((authority.to_string(), 80)),
    }
}

/// Validates an on-chain locator's content as a base URL: `http://` + a host,
/// no credentials, no query or fragment. Returns the normalized base (trailing
/// `/` trimmed). The `https://` refusal is the named transport boundary (module
/// doc): the envelope's security does not ride the transport, and no implicit
/// TLS default is dialled (ADR-048's posture).
fn validate_mailbox_base(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("empty mailbox locator".into());
    }
    let rest = match stripped_scheme(trimmed) {
        Some(rest) => rest,
        None => {
            return Err(format!(
                "mailbox locator {raw:?} is not an http:// URL (this Agent dials http:// \
                 only -- an https:// locator is refused, never dialled over an implicit \
                 TLS default; ADR-048's posture)"
            ))
        }
    };
    // SU4: the locator becomes request text, so every byte must be visible ASCII.
    // Control bytes (CR, LF) and spaces would let a locator add lines or requests.
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!(
            "mailbox locator {raw:?} holds a control byte or a space: it is refused, since \
             the locator is written into the request line and headers"
        ));
    }
    if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "mailbox locator {raw:?} must be http://host[:port] with no credentials, \
             query, or fragment"
        ));
    }
    Ok(trimmed.to_string())
}

/// An operator's mailbox: by the rules of [`validate_mailbox_base`], and
/// `https://` too, which its own certificate bundle verifies. The flag says
/// which. An on-chain locator stays `http://`.
fn validate_operator_mailbox(raw: &str) -> Result<(String, bool), String> {
    match raw.split_at_checked(8) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https://") => {
            // What follows the scheme is held to the same rules.
            let base = validate_mailbox_base(&format!("http://{rest}"))?;
            Ok((base.replacen("http://", "https://", 1), true))
        }
        _ => validate_mailbox_base(raw).map(|base| (base, false)),
    }
}

/// Strips a leading `http://` (case-insensitive), returning the remainder;
/// `None` for any other scheme (the caller names the refusal).
fn stripped_scheme(value: &str) -> Option<&str> {
    let (scheme, rest) = value.split_at_checked(7)?;
    scheme.eq_ignore_ascii_case("http://").then_some(rest)
}

/// Trims a fixed-size locator array at its trailing NULs (the zero padding
/// the on-chain writer's fixed 128-byte array carries).
fn trim_nul_terminator(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |pos| pos + 1);
    &bytes[..end]
}

/// A slot's frame with its rank: whether the key in force signed it, then its revision.
type RankedFrame = ((bool, u64), Vec<u8>);

/// AW8 limits: one mailbox, one lease, and how many leases are fetched at once.
pub const INGRESS_MAILBOX_LIMIT: Duration = Duration::from_secs(5);
pub const INGRESS_LEASE_LIMIT: Duration = Duration::from_secs(30);
/// How long one lease's mailboxes are asked in all. It is below `INGRESS_LEASE_LIMIT`, so silent mailboxes
/// leave the lease an answer without frames, never an error.
pub const INGRESS_FRAMES_LIMIT: Duration = Duration::from_secs(20);
pub const INGRESS_LEASE_CONCURRENCY: usize = 4;

/// ADR-044 Amendment 10: opens a part under a replaced key, when its digest was recorded under that key before
/// the change and the key's period is open. Only those digests are tried.
fn open_under_replaced<T>(
    changes: &[KeyChange],
    envelope: &[u8],
    mut open_under: impl FnMut(&[u8; 32]) -> Option<T>,
) -> Option<T> {
    let digest = key_period::digest(envelope);
    changes
        .iter()
        .filter(|change| change.applied.contains(&digest))
        .find_map(|change| open_under(&change.old_key))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use super::*;

    /// PQ18: the "come back soon" wait starts at 5 s, doubles, and stops at 30 s.
    #[test]
    fn later_waits_grow_from_five_seconds_to_thirty() {
        let waits: Vec<u64> = (1..=6).map(|n| super::later_wait(n).as_secs()).collect();
        assert_eq!(waits, vec![5, 10, 20, 30, 30, 30]);
    }

    #[test]
    fn a_mailbox_locator_with_control_bytes_or_spaces_is_refused() {
        // SU4: a CR, LF or space in a locator would be written into the request.
        for bad in [
            "http://h.example/x\r\nPOST /admin HTTP/1.1",
            "http://h.example/a b",
            "http://h.example/\tx",
            "http://h.example/\x7f",
            // A character of several bytes, also across the end of the scheme.
            "http://h.example/\u{e9}",
            "http:/\u{e9}h.example",
            "abcdef\u{e9}",
            "\u{1f600}\u{1f600}",
        ] {
            assert!(validate_mailbox_base(bad).is_err(), "accepted {bad:?}");
        }
        assert!(validate_mailbox_base("http://h.example:8081/prefix").is_ok());
    }

    #[test]
    fn mailbox_base_validation() {
        assert_eq!(
            validate_mailbox_base("http://127.0.0.1:8081").expect("valid"),
            "http://127.0.0.1:8081"
        );
        assert_eq!(
            validate_mailbox_base("http://mailbox.example.org/").expect("valid"),
            "http://mailbox.example.org"
        );
        // The named transport boundary: https is refused, never dialled.
        assert!(validate_mailbox_base("https://mailbox.example.org").is_err());
        // No scheme, credentials, query, fragment, empty: all refused.
        assert!(validate_mailbox_base("mailbox.example.org").is_err());
        assert!(validate_mailbox_base("http://user:pass@host").is_err());
        assert!(validate_mailbox_base("http://host?x=1").is_err());
        assert!(validate_mailbox_base("http://host#frag").is_err());
        assert!(validate_mailbox_base("").is_err());
        assert!(validate_mailbox_base("ftp://host").is_err());
    }

    #[test]
    fn nul_terminator_trims_the_fixed_array_padding() {
        let mut locator = [0u8; 128];
        locator[..5].copy_from_slice(b"abcde");
        assert_eq!(trim_nul_terminator(&locator), &b"abcde"[..]);
        let all_zero = [0u8; 128];
        assert!(trim_nul_terminator(&all_zero).is_empty());
        let full = [b'x'; 128];
        assert_eq!(trim_nul_terminator(&full).len(), 128);
    }

    // -- #300: the on-chain locator address policy -------------------------

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("test address parses")
    }

    /// #300's refusal table: every documented non-public class (the issue
    /// names loopback, RFC 1918, link-local incl. the metadata address,
    /// CGNAT and the IPv6 analogues), plus the range boundaries and the
    /// mapped/translated/compatible IPv4-embedded shapes.
    #[test]
    fn non_public_locator_table() {
        for text in [
            // IPv4 -- "this host", RFC 1918, CGNAT, loopback, link-local
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.1.1",
            "169.254.169.254", // the cloud metadata address the issue names
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "192.168.255.255",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.7",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            // IPv6 -- unspecified, loopback, ULA, link-local, deprecated
            // site-local, documentation, NAT64 local-use ...
            "::",
            "::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "febf::9",
            "fec0::1",
            "ff02::1",
            "ff0e::1",
            "2001:db8::1",
            "64:ff9b:1::1",
            "2002:0a00:0001::1",
            "2001::1",
            "3fff:fff::1",
            // ... and the IPv4-embedded shapes: mapped and
            // NAT64-translated (the embedded v4 decides) plus the
            // deprecated compatible form (refused outright).
            "::ffff:0.0.0.0",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::1.2.3.4",
            "64:ff9b::10.0.0.1",
            "64:ff9b::169.254.169.254",
        ] {
            let parsed = ip(text);
            assert!(
                non_public_address_reason(parsed).is_some(),
                "{text} must be refused as non-public"
            );
        }
    }

    /// #300's acceptance table: public addresses (incl. the boundaries
    /// just outside the refused ranges, and mapped/NAT64-translated
    /// PUBLIC addresses -- the embedded v4 decides).
    #[test]
    fn public_locator_table() {
        for text in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255", // just below CGNAT (100.64.0.0/10)
            "100.128.0.0",    // just above CGNAT
            "172.15.255.255", // just below RFC 1918's 172.16.0.0/12
            "172.32.0.0",     // just above
            "192.169.1.1",    // not 192.168.0.0/16, not 192.0.2.0/24
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",   // mapped public
            "64:ff9b::8.8.8.8", // NAT64-translated public
        ] {
            let parsed = ip(text);
            assert!(
                non_public_address_reason(parsed).is_none(),
                "{text} must be accepted as public"
            );
        }
    }

    /// A mock [`HostResolver`] answering each call from a scripted list --
    /// the DNS-rebinding test answers "public then private" and asserts
    /// the second answer is never consulted.
    struct ScriptedResolver {
        answers: Mutex<Vec<Vec<IpAddr>>>,
        calls: AtomicUsize,
    }

    impl ScriptedResolver {
        fn new(answers: Vec<Vec<IpAddr>>) -> Self {
            Self {
                answers: Mutex::new(answers),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl HostResolver for ScriptedResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, String> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let answers = self.answers.lock().unwrap();
            answers
                .get(call)
                .cloned()
                .ok_or_else(|| "scripted resolver ran out of answers".to_string())
        }
    }

    /// #300's DNS-rebinding test: the resolver answers PUBLIC on the first
    /// lookup and PRIVATE on the second. The policy checks the first
    /// answer and the dial target is built from it -- the second (rebound)
    /// answer is never consulted: a dial-by-hostname design would consult
    /// it and connect to the private address.
    #[tokio::test]
    async fn rebinding_the_second_answer_is_never_consulted() {
        let resolver = ScriptedResolver::new(vec![
            vec![ip("93.184.216.34")], // the first answer: public
            vec![ip("127.0.0.1")],     // the rebound answer: private
        ]);
        let target = resolve_locator_target(&resolver, false, "http://rebind.test:8080")
            .await
            .expect("the first (public) answer must carry the locator");
        assert_eq!(target.base, "http://93.184.216.34:8080");
        assert_eq!(target.host_header, "rebind.test:8080");
        assert_eq!(
            resolver.calls(),
            1,
            "the resolver is consulted ONCE -- the rebound second answer \
             must never reach the socket"
        );
    }

    /// #300's opt-in: OFF (the default) refuses a non-public locator,
    /// naming the class and the opt-in; ON accepts it (the loud warn in
    /// `check_locator_address` is the other half -- dev/E2E only).
    #[tokio::test]
    async fn the_dev_opt_in_gates_non_public_locators() {
        // OFF (the default): the metadata address is refused, by name.
        let resolver = ScriptedResolver::new(vec![vec![ip("169.254.169.254")]]);
        let error = resolve_locator_target(&resolver, false, "http://meta.test")
            .await
            .expect_err("a non-public locator is refused by default");
        assert!(error.contains("169.254.169.254"), "{error}");
        assert!(error.contains("allow_non_public_locators_dev"), "{error}");

        // ON: the same locator is accepted, dialled at the checked IP.
        let resolver = ScriptedResolver::new(vec![vec![ip("169.254.169.254")]]);
        let target = resolve_locator_target(&resolver, true, "http://meta.test")
            .await
            .expect("the dev opt-in accepts it");
        assert_eq!(target.base, "http://169.254.169.254:80");
        assert_eq!(target.host_header, "meta.test");
    }

    /// A literal IP names itself: the policy applies directly and the
    /// resolver is never consulted.
    #[tokio::test]
    async fn literal_addresses_skip_dns_but_not_the_policy() {
        let resolver = ScriptedResolver::new(vec![]);
        // The metadata address as a literal: refused, resolver never asked.
        let error = resolve_locator_target(&resolver, false, "http://169.254.169.254")
            .await
            .expect_err("a literal non-public locator is refused");
        assert!(error.contains("169.254.169.254"), "{error}");
        assert_eq!(resolver.calls(), 0, "a literal IP is not resolved");
        // A public literal: accepted, resolver never asked.
        let target = resolve_locator_target(&resolver, false, "http://93.184.216.34:8080")
            .await
            .expect("a literal public locator is accepted");
        assert_eq!(target.base, "http://93.184.216.34:8080");
        assert_eq!(resolver.calls(), 0);
    }

    /// ONE non-public answer refuses the locator in full: an attacker's
    /// DNS answering with a public/private mix gains nothing.
    #[tokio::test]
    async fn any_non_public_answer_refuses_the_locator() {
        let resolver = ScriptedResolver::new(vec![vec![ip("93.184.216.34"), ip("10.0.0.1")]]);
        let error = resolve_locator_target(&resolver, false, "http://mix.test")
            .await
            .expect_err("a public/private mix is refused");
        assert!(error.contains("10.0.0.1"), "{error}");
    }

    /// A locator's path prefix survives the resolve-and-dial: the dialled
    /// URL keeps the configured path (`http://<ip>:<port><path>/envelopes/
    /// <id>`) -- the pre-#300 fetch semantics, with the hostname replaced
    /// by the checked IP.
    #[tokio::test]
    async fn a_locator_path_prefix_survives_the_dial() {
        let resolver = ScriptedResolver::new(vec![vec![ip("93.184.216.34")]]);
        let target = resolve_locator_target(&resolver, false, "http://mail.test/mailbox")
            .await
            .expect("a public locator with a path prefix is accepted");
        assert_eq!(target.base, "http://93.184.216.34:80");
        assert_eq!(target.path, "/mailbox");
        assert_eq!(target.host_header, "mail.test");
    }

    /// IPv6 literals are bracketed in the dial base (RFC 3986's URL form);
    /// the ULA analogue is refused.
    #[tokio::test]
    async fn ipv6_literals_are_bracketed_and_ulas_refused() {
        let resolver = ScriptedResolver::new(vec![]);
        let target = resolve_locator_target(
            &resolver,
            false,
            "http://[2606:2800:220:1:248:1893:25c8:1946]:8080",
        )
        .await
        .expect("a public v6 literal is accepted");
        assert_eq!(
            target.base,
            "http://[2606:2800:220:1:248:1893:25c8:1946]:8080"
        );
        assert_eq!(
            target.host_header,
            "[2606:2800:220:1:248:1893:25c8:1946]:8080"
        );
        assert!(
            resolve_locator_target(&resolver, false, "http://[fd00::1]:80")
                .await
                .is_err()
        );
    }

    /// Records every verified spec the deploy hook receives.
    struct RecordingHandler {
        specs: Mutex<Vec<VerifiedSpec>>,
    }

    #[async_trait]
    impl VerifiedSpecHandler for RecordingHandler {
        async fn on_verified_spec(&self, verified: VerifiedSpec) -> Result<(), DeployRefusal> {
            self.specs.lock().unwrap().push(verified);
            Ok(())
        }
    }

    /// A deploy hook that takes longer than the delivery bound. The clock
    /// is paused only once the hook runs, after the real socket I/O.
    struct SlowHandler {
        finished: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl VerifiedSpecHandler for SlowHandler {
        async fn on_verified_spec(&self, _verified: VerifiedSpec) -> Result<(), DeployRefusal> {
            tokio::time::pause();
            tokio::time::sleep(DELIVERY_ATTEMPT_TIMEOUT * 3).await;
            self.finished
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// A chain with one live scheduled lease committing to `spec`, plus the
    /// Agent's key and the tenant's envelope for it.
    fn scheduled_lease(
        lease_id: u64,
        spec: &[u8],
    ) -> (Arc<crate::testutil::TestChain>, PrivateKey, Vec<u8>) {
        let private = PrivateKey::from_seed(&[0x11; 32]).expect("test seed");
        let info = hybridkem::envelope_info(&[0xaa; 32], lease_id);
        let envelope = hybridkem::seal(&private.public_key(), &info, spec).expect("seal");
        let chain = Arc::new(crate::testutil::TestChain::new());
        chain.with_lease(
            lease_id,
            &Lease {
                provider: [0x11; 32],
                consumer: [0x22; 32],
                resource_hash: codec::spec_hash_v2(spec),
                start: 90,
                end: 5000,
                state: LeaseState::Active,
            },
        );
        chain.with_scheduled(
            lease_id,
            &SchedulingRecord {
                workload_id_hash: [0x44; 32],
                provider: [0x11; 32],
                cpu: 1000,
                ram: 512,
                storage: 10,
                scheduled_at: 90,
            },
        );
        chain.storage.lock().unwrap().insert(
            codec::timestamp_now_storage_key(),
            1_700_000_000_000u64.to_le_bytes().to_vec(),
        );
        (chain, private, envelope)
    }

    type Authority = (rcgen::Certificate, rcgen::KeyPair);

    fn authority() -> Authority {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        (params.self_signed(&key).unwrap(), key)
    }

    /// Answers 200 over TLS 1.3 with a certificate for 127.0.0.1.
    async fn tls_mailbox(authority: &Authority) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .signed_by(&key, &authority.0, &authority.1)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            agent_tls::openinfra_crypto_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut head = [0u8; 4096];
                let _ = stream.read(&mut head).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            }
        });
        base
    }

    fn operator_mailboxes(urls: &[String], ca: &[&Authority]) -> Result<Mailboxes, String> {
        let options = DeliveryOptions {
            operator_ca: ca.iter().map(|a| a.0.pem().into_bytes()).collect(),
            ..Default::default()
        };
        let chain = Arc::new(crate::testutil::TestChain::new());
        Mailboxes::new(chain, urls, options)
    }

    async fn status(mailboxes: &Mailboxes, base: &str) -> Result<u16, String> {
        let candidate = Candidate {
            base: base.to_string(),
            onchain: false,
        };
        let request = mailboxes
            .request(&candidate, reqwest::Method::GET, "/x")
            .await?;
        let response = request.send().await.map_err(|error| error.to_string())?;
        Ok(response.status().as_u16())
    }

    #[tokio::test]
    async fn an_https_operator_mailbox_is_verified_by_its_own_authority() {
        let (ours, theirs) = (authority(), authority());
        let a = tls_mailbox(&ours).await;
        let b = tls_mailbox(&theirs).await;
        let urls = [a.clone(), b.clone()];

        let each = operator_mailboxes(&urls, &[&ours, &theirs]).expect("one bundle each");
        assert_eq!(status(&each, &a).await, Ok(200));
        assert_eq!(status(&each, &b).await, Ok(200));

        // One operator's authority does not vouch for the other's mailbox.
        let swapped = operator_mailboxes(&urls, &[&theirs, &ours]).expect("builds");
        assert!(status(&swapped, &a).await.is_err());
        assert!(status(&swapped, &b).await.is_err());

        let one = operator_mailboxes(&urls, &[&ours]).expect("one bundle for all");
        assert_eq!(status(&one, &a).await, Ok(200));
        assert!(status(&one, &b).await.is_err());
    }

    #[test]
    fn an_https_operator_mailbox_needs_a_bundle() {
        let ours = authority();
        let url = "https://mailbox.example.org".to_string();
        let urls = [url.clone(), "http://127.0.0.1:8081".to_string()];
        assert!(operator_mailboxes(&urls, &[]).is_err());
        assert!(operator_mailboxes(&urls, &[&ours, &ours, &ours]).is_err());
        let options = DeliveryOptions {
            operator_ca: vec![b"no certificate here".to_vec()],
            ..Default::default()
        };
        let chain = Arc::new(crate::testutil::TestChain::new());
        assert!(Mailboxes::new(chain, &[url], options).is_err());
        assert!(operator_mailboxes(&urls, &[&ours]).is_ok());
        assert!(operator_mailboxes(&urls[1..], &[]).is_ok());
    }

    #[tokio::test]
    async fn a_deploy_may_outlast_the_delivery_bound() {
        let lease_id = 7u64;
        // A payload that scans as proto3: field 1, 62 bytes.
        let mut spec = vec![0xa5u8; 32];
        spec.extend_from_slice(&[0x0a, 62]);
        spec.extend_from_slice(&[b'x'; 62]);
        let (chain, private, envelope) = scheduled_lease(lease_id, &spec);
        let port = spawn_mailbox("200 OK", envelope).await;
        let handler = Arc::new(SlowHandler {
            finished: std::sync::atomic::AtomicBool::new(false),
        });
        let delivery = SpecDelivery::new(
            chain as Arc<dyn ChainVerifier>,
            private,
            vec![format!("http://127.0.0.1:{port}")],
            Arc::clone(&handler) as Arc<dyn VerifiedSpecHandler>,
        )
        .expect("delivery builds");

        let outcome = delivery.try_deliver(lease_id).await.expect("attempt");
        assert!(matches!(outcome, DeliveryOutcome::Handed), "{outcome:?}");
        // PQ4: the hook runs in the lease's task; wait for that task to end (paused clock: the
        // hook's own sleep advances it, so the bound is in iterations, not seconds).
        for _ in 0..5000 {
            if handler.finished.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(handler.finished.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn hanging_mailboxes_end_the_attempt_at_the_bound() {
        let lease_id = 7u64;
        let (chain, private, _envelope) = scheduled_lease(lease_id, &[0xa5; 64]);
        // Accepted by the OS backlog, never answered.
        let mut listeners = Vec::new();
        let mut mailboxes = Vec::new();
        for _ in 0..3 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            mailboxes.push(format!(
                "http://127.0.0.1:{}",
                listener.local_addr().expect("addr").port()
            ));
            listeners.push(listener);
        }
        let handler = Arc::new(RecordingHandler {
            specs: Mutex::new(Vec::new()),
        });
        let delivery = SpecDelivery::new(
            chain as Arc<dyn ChainVerifier>,
            private,
            mailboxes,
            Arc::clone(&handler) as Arc<dyn VerifiedSpecHandler>,
        )
        .expect("delivery builds");

        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let outcome = delivery.try_deliver(lease_id).await.expect("attempt");
        assert!(matches!(outcome, DeliveryOutcome::Nothing), "{outcome:?}");
        assert!(started.elapsed() <= DELIVERY_ATTEMPT_TIMEOUT + Duration::from_secs(1));
        assert!(handler.specs.lock().unwrap().is_empty());
        // The next pass does not wait for the same mailboxes again: the wait grows from 5 s.
        let outcome = delivery.try_deliver(lease_id).await.expect("attempt");
        assert!(matches!(outcome, DeliveryOutcome::Backoff), "{outcome:?}");
        tokio::time::advance(RETRY_FIRST).await;
        let outcome = delivery.try_deliver(lease_id).await.expect("attempt");
        assert!(matches!(outcome, DeliveryOutcome::Nothing), "{outcome:?}");
    }

    #[tokio::test]
    async fn a_verified_spec_names_the_lease_consumer_as_its_tenant() {
        let lease_id = 7u64;
        // A payload that scans as proto3: field 1, 62 bytes.
        let mut spec = vec![0xa5u8; 32];
        spec.extend_from_slice(&[0x0a, 62]);
        spec.extend_from_slice(&[b'x'; 62]);
        let (chain, private, envelope) = scheduled_lease(lease_id, &spec);
        let port = spawn_mailbox("200 OK", envelope).await;
        let handler = Arc::new(RecordingHandler {
            specs: Mutex::new(Vec::new()),
        });
        let delivery = SpecDelivery::new(
            chain as Arc<dyn ChainVerifier>,
            private,
            vec![format!("http://127.0.0.1:{port}")],
            Arc::clone(&handler) as Arc<dyn VerifiedSpecHandler>,
        )
        .expect("delivery builds");

        delivery.try_deliver(lease_id).await.expect("attempt");
        // PQ4: the hook runs in the lease's task.
        for _ in 0..500 {
            if !handler.specs.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let specs = handler.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].tenant(),
            agent_core::TenantAccount::from_committed_lease([0x22; 32])
        );
    }

    /// The minimal HTTP/1.1 responder (the pull.rs fixture's shape): every
    /// GET answers `status` + `body`. Returns the bound loopback port.
    async fn spawn_mailbox(status: &'static str, body: Vec<u8>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mailbox");
        let port = listener.local_addr().expect("mailbox addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await.unwrap_or(0);
                    let mut response = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(&body);
                    let _ = socket.write_all(&response).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        port
    }

    /// #300's operator exemption + no-veto, end to end through
    /// `try_deliver`: the operator's mailbox (loopback -- exempt, no opt-in
    /// needed) delivers the verified spec WHILE the lease's on-chain
    /// locator names the metadata address (refused by the policy, skipped
    /// -- never a veto). The hook receives the exact committed bytes.
    #[tokio::test]
    async fn an_operator_mailbox_is_exempt_and_a_refused_locator_is_no_veto() {
        let lease_id = 7u64;
        let spec: Vec<u8> = {
            let mut spec = vec![0xa5u8; 32];
            spec.extend_from_slice(&[0x0a, 0x04, b't', b'e', b's', b't']);
            spec
        };
        // The tenant's envelope: sealed to the Agent's key under the
        // fixture chain's genesis ([0xaa; 32] -- TestChain) + lease id.
        let private = PrivateKey::from_seed(&[0x11; 32]).expect("test seed");
        let info = hybridkem::envelope_info(&[0xaa; 32], lease_id);
        let envelope = hybridkem::seal(&private.public_key(), &info, &spec).expect("seal");

        // The operator's mailbox: loopback, holding the envelope. Exempt
        // from the address policy (the operator configured it).
        let mailbox_port = spawn_mailbox("200 OK", envelope.clone()).await;

        // The chain: a live lease committing to the spec + its scheduled
        // record + the chain clock + ONE on-chain locator: the metadata
        // address (the issue's named attack).
        let chain = Arc::new(crate::testutil::TestChain::new());
        let lease = Lease {
            provider: [0x11; 32],
            consumer: [0x22; 32],
            resource_hash: codec::spec_hash_v2(&spec),
            start: 90,
            end: 5000,
            state: LeaseState::Active,
        };
        chain.with_lease(lease_id, &lease);
        chain.with_scheduled(
            lease_id,
            &SchedulingRecord {
                workload_id_hash: [0x44; 32],
                provider: [0x11; 32],
                cpu: 1000,
                ram: 512,
                storage: 10,
                scheduled_at: 90,
            },
        );
        chain.storage.lock().unwrap().insert(
            codec::timestamp_now_storage_key(),
            1_700_000_000_000u64.to_le_bytes().to_vec(),
        );
        let url = "http://169.254.169.254";
        let mut locator_value = codec::compact_encode(1u64);
        let mut locator = [0u8; 128];
        locator[..url.len()].copy_from_slice(url.as_bytes());
        locator_value.extend_from_slice(&locator);
        chain.storage.lock().unwrap().insert(
            codec::delivery_locators_storage_key(lease_id),
            locator_value,
        );

        // Strict default (`new`): the operator mailbox is exempt, the
        // on-chain locator is not -- and the refusal must not veto the
        // operator's mailbox.
        let handler = Arc::new(RecordingHandler {
            specs: Mutex::new(Vec::new()),
        });
        let delivery = SpecDelivery::new(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            private,
            vec![format!("http://127.0.0.1:{mailbox_port}")],
            Arc::clone(&handler) as Arc<dyn VerifiedSpecHandler>,
        )
        .expect("delivery builds");

        let outcome = delivery.try_deliver(lease_id).await.expect("attempt");
        assert!(
            matches!(outcome, DeliveryOutcome::Handed),
            "the operator mailbox must deliver despite the refused on-chain locator: {outcome:?}"
        );
        // PQ4: the hook runs in the lease's task; wait for its record.
        for _ in 0..500 {
            if !handler.specs.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let specs = handler.specs.lock().unwrap();
        assert_eq!(specs.len(), 1, "exactly one verified delivery");
        assert_eq!(specs[0].spec_bytes, spec, "the exact committed bytes");
    }

    #[tokio::test]
    async fn aw8_a_mailbox_that_never_answers_costs_its_lease_one_bounded_wait() {
        let lease_id = 7u64;
        let (chain, private, _envelope) = scheduled_lease(lease_id, &[0xa5; 64]);
        // Accepted by the OS backlog, never answered.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("addr").port()
        );
        let handler = Arc::new(RecordingHandler {
            specs: Mutex::new(Vec::new()),
        });
        let delivery = Arc::new(
            SpecDelivery::new(
                chain as Arc<dyn ChainVerifier>,
                private,
                vec![url],
                handler as Arc<dyn VerifiedSpecHandler>,
            )
            .expect("delivery builds"),
        );

        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        delivery.fetch_ingress_slots_each(&[lease_id], [0x11; 32], tx);
        let (lease, outcome) = rx.recv().await.expect("the lease answers");
        assert_eq!(lease, lease_id);
        // Four slots, each waiting at most one mailbox limit, under the lease limit.
        assert!(
            started.elapsed() <= INGRESS_LEASE_LIMIT,
            "{:?}",
            started.elapsed()
        );
        let fetch = outcome
            .expect("the lease answers with what it has")
            .expect("still this provider's lease");
        assert!(fetch.frames.iter().all(|f| f.is_none()));
        drop(listener);
    }

    /// Never answers a name lookup.
    struct SilentResolver;

    #[async_trait]
    impl HostResolver for SilentResolver {
        async fn resolve(&self, _: &str, _: u16) -> Result<Vec<IpAddr>, String> {
            std::future::pending().await
        }
    }

    /// A name lookup that never ends costs a slot the same bounded wait as a silent mailbox.
    #[tokio::test(start_paused = true)]
    async fn a_name_lookup_that_hangs_is_within_the_slot_limit() {
        let (chain, private, _envelope) = scheduled_lease(7, &[0xa5; 64]);
        let mut value = crate::codec::compact_encode(1);
        let mut locator = [0u8; 128];
        let url = b"http://mailbox.example";
        locator[..url.len()].copy_from_slice(url);
        value.extend_from_slice(&locator);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(crate::codec::delivery_locators_storage_key(7), value);
        let delivery = SpecDelivery::with_options(
            chain as Arc<dyn ChainVerifier>,
            private,
            Vec::new(),
            Arc::new(RecordingHandler {
                specs: Mutex::new(Vec::new()),
            }),
            DeliveryOptions {
                resolver: Some(Arc::new(SilentResolver)),
                ..Default::default()
            },
        )
        .expect("delivery builds");
        let started = tokio::time::Instant::now();
        let fetch = delivery
            .fetch_ingress_slots(7, [0x11; 32])
            .await
            .expect("an answer")
            .expect("still this provider's lease");
        assert!(fetch.frames.iter().all(Option::is_none));
        assert!(started.elapsed() >= INGRESS_MAILBOX_LIMIT);
        assert!(started.elapsed() <= INGRESS_FRAMES_LIMIT);
    }

    /// The frame of the key in force is taken before one of a replaced key with a higher revision, and
    /// silent mailboxes beside it take no lease's answer away.
    #[tokio::test]
    async fn the_key_in_forces_frame_comes_before_a_higher_one_of_a_replaced_key() {
        let mut old = crate::ingress_slots::tests::Tenant::new();
        let mut new = crate::ingress_slots::tests::Tenant::new();
        let (chain, private, _envelope) = scheduled_lease(7, &[0xa5; 64]);
        let genesis = chain.signing_genesis_hash().await.unwrap();
        (old.genesis, new.genesis) = (genesis, genesis);
        chain.with_lease(
            7,
            &Lease {
                provider: [0x11; 32],
                consumer: old.account(),
                resource_hash: [0; 32],
                start: 90,
                end: 5000,
                state: LeaseState::Active,
            },
        );
        chain.storage.lock().unwrap().insert(
            codec::map_storage_key("Keys", "CurrentKey", &old.account()),
            new.account().to_vec(),
        );
        let folder = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(folder.path());
        store
            .observe(&old.account(), &old.account(), 1, 1_000)
            .unwrap();
        let high = spawn_mailbox("200 OK", old.frame(0, u64::MAX, [1; 32], 80)).await;
        let expected = new.frame(0, 1, [2; 32], 80);
        let low = spawn_mailbox("200 OK", expected.clone()).await;
        let silent: Vec<std::net::TcpListener> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("bind"))
            .collect();
        let mut urls = vec![high, low];
        urls.extend(silent.iter().map(|l| l.local_addr().unwrap().port()));
        let handler = Arc::new(RecordingHandler {
            specs: Mutex::new(Vec::new()),
        });
        let build = |ports: &[u16]| {
            Arc::new(
                SpecDelivery::new(
                    Arc::clone(&chain) as Arc<dyn ChainVerifier>,
                    private.clone(),
                    ports
                        .iter()
                        .map(|port| format!("http://127.0.0.1:{port}"))
                        .collect(),
                    Arc::clone(&handler) as Arc<dyn VerifiedSpecHandler>,
                )
                .expect("delivery builds")
                .with_key_changes(store.clone()),
            )
        };
        let fetch = build(&urls[..2])
            .fetch_ingress_slots(7, [0x11; 32])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetch.signer, new.account());
        assert_eq!(fetch.open_keys, Some(vec![old.account()]));
        assert_eq!(fetch.open_period_ends.len(), 1);
        assert_eq!(fetch.frames[0], Some(expected));

        tokio::time::pause();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        build(&urls[2..]).fetch_ingress_slots_each(&[7], [0x11; 32], tx);
        let (_, outcome) = rx.recv().await.unwrap();
        let fetch = outcome.expect("an answer without frames").unwrap();
        assert_eq!(fetch.open_period_ends.len(), 1);
    }

    #[tokio::test]
    async fn aw8_a_slow_lease_does_not_hold_another_lease_back() {
        let (chain, private, _envelope) = scheduled_lease(7, &[0xa5; 64]);
        // Lease 8 is ended: its answer needs no mailbox at all.
        chain.with_lease(
            8,
            &Lease {
                provider: [0x11; 32],
                consumer: [0x22; 32],
                resource_hash: [0; 32],
                start: 90,
                end: 5000,
                state: LeaseState::Completed,
            },
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("addr").port()
        );
        let handler = Arc::new(RecordingHandler {
            specs: Mutex::new(Vec::new()),
        });
        let delivery = Arc::new(
            SpecDelivery::new(
                chain as Arc<dyn ChainVerifier>,
                private,
                vec![url],
                handler as Arc<dyn VerifiedSpecHandler>,
            )
            .expect("delivery builds"),
        );

        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        delivery.fetch_ingress_slots_each(&[7, 8], [0x11; 32], tx);
        // Lease 8 is answered at once, while lease 7 still waits on its silent mailbox.
        let (first, outcome) = rx.recv().await.expect("an answer");
        assert_eq!(
            first, 8,
            "the ended lease is not held behind the silent one"
        );
        assert!(
            matches!(outcome, Ok(None)),
            "{:?}",
            outcome.as_ref().map(|o| o.is_some())
        );
        assert!(
            started.elapsed() < INGRESS_MAILBOX_LIMIT,
            "{:?}",
            started.elapsed()
        );
        let (second, _) = rx.recv().await.expect("lease 7 answers too");
        assert_eq!(second, 7);
        drop(listener);
    }
}

#[cfg(test)]
mod replaced_key_part_tests {
    use super::*;

    const OLD: [u8; 32] = [0x11; 32];
    const NEW: [u8; 32] = [0x99; 32];

    fn change_with(old: [u8; 32], frame: &[u8]) -> KeyChange {
        let mut change = KeyChange::first_seen([0x22; 32], old, 500, 1_000);
        change.record_applied(key_period::digest(frame));
        change
    }

    #[test]
    fn a_part_recorded_under_the_replaced_key_opens_with_that_key() {
        let frame = b"layers part";
        let changes = vec![change_with(OLD, frame)];
        let opened = open_under_replaced(&changes, frame, |key| (*key == OLD).then_some(7));
        assert_eq!(opened, Some(7));
    }

    #[test]
    fn a_part_that_was_not_recorded_under_the_replaced_key_is_not_tried() {
        let changes = vec![change_with(OLD, b"the recorded part")];
        let opened = open_under_replaced(&changes, b"another part", |_| Some(7));
        assert_eq!(opened, None);
    }

    #[test]
    fn a_record_is_tried_under_its_own_old_key() {
        let frame = b"layers part";
        let changes = vec![change_with(NEW, frame)];
        let opened = open_under_replaced(&changes, frame, |key| (*key == NEW).then_some(7));
        assert_eq!(
            opened,
            Some(7),
            "the old key of this record is NEW, so it is tried with NEW"
        );
        let none = open_under_replaced(&[], frame, |_| Some(7));
        assert_eq!(none, None);
    }
}
