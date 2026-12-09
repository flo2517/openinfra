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
//! The transport is `http://` only in this slice, named honestly: the
//! envelope's confidentiality and integrity do not come from the transport
//! (HPKE + the commitment check carry them), and an `https://` locator is
//! refused loudly rather than dialled over an implicit TLS default
//! (ADR-048's posture -- no transport default is left to the library). A
//! TLS mailbox transport is future work; a locator that needs one stays a
//! withheld spec (timeout -> abandonment), never a silent downgrade.
//!
//! **What a delivered spec is.** The envelope's plaintext is the tenant's
//! `spec_bytes`: ADR-045 §2's exact encoded `WorkloadSpec` -- this
//! repository's pinned serialization is `salt(32) ‖ proto3-encoded
//! DeployRequest` (the PR body names the decision and its reasoning; the
//! salt is ADR-045 §2's hiding field, the payload carries every field the
//! Agent acts on). The chain never sees any of it; the on-chain commitment
//! is only the 32-byte [`spec_hash_v2`](crate::codec::spec_hash_v2).
//!
//! **Verification, in order (every step a named refusal).**
//!
//! 1. The finalized lease exists, names this Agent, is live (Created or
//!    Active -- the J3 note below), and has not run its term.
//! 2. The `ScheduledLeases` record exists (the on-chain path's capacity
//!    commitment; the handler's check 3 bounds the spec's limits by it).
//! 3. An envelope opens under `info(genesis, lease_id)` -- wrong key, wrong
//!    lease, wrong chain, or tampering all fail here, by construction.
//! 4. `spec_hash_v2(spec_bytes)` equals the finalized lease's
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
//! **J3, stated (pull.rs's module doc names the boundary).** The push
//! path's check 1 requires `Active`; an on-chain-scheduled lease is created
//! `Created` and today only the Control Plane's bridge activates it -- the
//! authority ADR-043 removes. This module does NOT require `Active` for the
//! pull path, and the reasoning is the one pull.rs's doc asks the DEPLOY
//! trigger to settle: J3 guards the PUSH path against a compromised Control
//! Plane activating-or-not a lease at will; the pull path has no Control
//! Plane in the loop. What authorizes a pull deploy instead is stronger: a
//! FINALIZED `schedule_workload` decision that atomically reserved the
//! provider's capacity and created the lease (ADR-038 §2's atomicity), read
//! at the verified finalized head, naming this Agent, with the spec
//! commitment matching. A `Created`-state on-chain-scheduled lease IS the
//! chain's commitment; requiring a CP-signed activation would re-introduce
//! the very authority this path exists to remove. The runtime's own
//! confirmation gate agrees (OQ6: Created is confirmable).
//!
//! **Bounds.** Per delivery attempt: one pass over ≤2 on-chain locators +
//! the operator-configured mailboxes, each GET bounded by the HTTP client's
//! timeout and a 256 KiB body cap, the whole attempt wrapped in
//! [`DELIVERY_ATTEMPT_TIMEOUT`]. Nothing here is durable state: a restart
//! re-discovers from the chain (the watcher's J5 discipline).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tracing::{info, warn};

use crate::codec::{self, Lease, LeaseState, SchedulingRecord};
use crate::hybridkem::{self, PrivateKey};
use crate::verifier::{ChainError, ChainVerifier};

/// The ADR-045 §4 size bound on an envelope (256 KiB): a larger answer is
/// refused, never buffered (the mailbox enforces the same bound on Put;
/// the client enforces it again because the mailbox is untrusted).
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;

/// The whole-delivery-attempt bound: a slow or hanging mailbox must not
/// stall the watcher's scan cycle. On expiry the attempt ends as "nothing
/// yet" (loudly logged) and the next cycle retries.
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

/// The deploy hook: implemented above this crate (agent-api's
/// `specdelivery`), because deploying needs the executor, the proto types
/// and the confirmation queue -- none of which belong in the chain-access
/// layer. Returning `Err` is a named, logged failure; the watcher keeps the
/// lease tracked (the next cycle's dedupe prevents a double deploy).
#[async_trait]
pub trait VerifiedSpecHandler: Send + Sync {
    /// Handles one fully verified spec delivery.
    async fn on_verified_spec(&self, verified: VerifiedSpec) -> Result<(), String>;
}

/// Why a delivery attempt produced no deploy. Every variant names itself
/// for the watcher's logging; none is silent.
#[derive(Debug)]
pub enum DeliveryOutcome {
    /// The hook ran (its own success/failure is the hook's to report).
    Handled,
    /// No envelope at any locator yet (404s / unreachable mailboxes): keep
    /// awaiting -- the timeout remains the fail-closed path's owner.
    Nothing,
    /// A named refusal: NO candidate delivered a matching spec and at least
    /// one produced a mismatching envelope (the reason lists every
    /// candidate's failure), the lease's chain state is terminal/disputed,
    /// or the deploy hook refused. The watcher logs it (once per lease per
    /// class) and keeps the lease tracked until the timeout abandons it.
    Refused(String),
}

/// The delivery component: the Agent's mailbox client + envelope opener +
/// commitment verifier. Constructed once per process (agent-cli, pull
/// mode) from the configured [`ChainVerifier`], the Agent's X-Wing seed,
/// the operator-configured mailbox base URLs, and the deploy hook.
pub struct SpecDelivery {
    verifier: Arc<dyn ChainVerifier>,
    private_key: Arc<PrivateKey>,
    mailboxes: Vec<String>,
    handler: Arc<dyn VerifiedSpecHandler>,
    http: reqwest::Client,
}

impl SpecDelivery {
    /// Builds the component. `mailboxes` are the operator-configured base
    /// URLs (ADR-045 §4: "may also poll mailboxes its operator configures");
    /// each is validated here (fail-fast at construction -- a bad config is
    /// a startup error, never a silently-skipped mailbox).
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        private_key: PrivateKey,
        mailboxes: Vec<String>,
        handler: Arc<dyn VerifiedSpecHandler>,
    ) -> Result<Self, String> {
        let mut validated = Vec::with_capacity(mailboxes.len());
        for mailbox in &mailboxes {
            validated.push(validate_mailbox_base(mailbox)?);
        }
        let http = reqwest::Client::builder()
            .timeout(HTTP_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| format!("mailbox HTTP client: {error}"))?;
        Ok(Self {
            verifier,
            private_key: Arc::new(private_key),
            mailboxes: validated,
            handler,
            http,
        })
    }

    /// One delivery attempt for `lease_id` (the watcher's awaiting-spec
    /// branch): poll → open → verify → hand to the hook. Every chain read
    /// targets the verified finalized head; every mailbox answer is
    /// untrusted input (bounded, hash-verified).
    pub async fn try_deliver(&self, lease_id: u64) -> Result<DeliveryOutcome, ChainError> {
        let attempt =
            tokio::time::timeout(DELIVERY_ATTEMPT_TIMEOUT, self.try_deliver_inner(lease_id)).await;
        match attempt {
            Ok(result) => result,
            Err(_elapsed) => {
                warn!(
                    lease_id,
                    timeout_secs = DELIVERY_ATTEMPT_TIMEOUT.as_secs(),
                    "spec delivery attempt timed out (a slow or hanging mailbox); retrying \
                     on the next cycle"
                );
                Ok(DeliveryOutcome::Nothing)
            }
        }
    }

    async fn try_deliver_inner(&self, lease_id: u64) -> Result<DeliveryOutcome, ChainError> {
        // -- 1. The finalized lease: exists, live, term not run. (The
        // provider check ran in the watcher's discovery; re-reading the
        // lease here is for resource_hash + term + state.)
        let head = self.verifier.finalized_head().await?;
        let lease = match self.verifier.read_lease(lease_id).await? {
            Some(lease) => lease,
            None => {
                // Removed between discovery and this read (an abandonment
                // landed): nothing to deliver for.
                return Ok(DeliveryOutcome::Nothing);
            }
        };
        if !matches!(lease.state, LeaseState::Created | LeaseState::Active) {
            return Ok(DeliveryOutcome::Refused(format!(
                "lease is {:?} (terminal or disputed): no spec delivery",
                lease.state
            )));
        }
        if head.number >= u64::from(lease.end) {
            return Ok(DeliveryOutcome::Refused(format!(
                "lease term ran (head {} >= end {}): no spec delivery",
                head.number, lease.end
            )));
        }

        // -- 2. The ScheduledLeases record: the on-chain path's capacity
        // commitment (the hook's check 3 bounds the spec by it).
        let scheduled = match self.verifier.read_scheduled(lease_id).await? {
            Some(record) => record,
            None => {
                return Ok(DeliveryOutcome::Refused(
                    "ScheduledLeases record gone (abandoned?): no spec delivery".into(),
                ));
            }
        };

        // -- 3. The locators: the lease's on-chain delivery locators first
        // (the tenant named them in schedule_workload), then the
        // operator-configured mailboxes.
        let mut candidates = self.onchain_locators(lease_id).await?;
        candidates.extend(self.mailboxes.iter().cloned());
        if candidates.is_empty() {
            // No locator anywhere: the spec cannot arrive through a
            // channel this Agent knows -- the timeout owns the fail-closed
            // path. Nothing to poll (and nothing logged per cycle: the
            // watcher's awaiting-spec log already names the lease).
            return Ok(DeliveryOutcome::Nothing);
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
        for base in &candidates {
            match self.fetch_envelope(base, lease_id).await? {
                Fetch::Envelope(envelope) => {
                    // -- 4. Open: wrong key / lease / chain / tampering all
                    // fail here, by construction (the AEAD + the bound
                    // info). A failure moves to the next locator (the
                    // envelope at THIS locator is corrupt or foreign); the
                    // tenant seals the same spec_bytes to every locator, so
                    // a second locator carrying a different envelope is
                    // itself suspicious -- and every candidate is verified
                    // identically, so nothing is trusted by order.
                    let spec_bytes = match hybridkem::open(&self.private_key, &info, &envelope) {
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
                    let computed = codec::spec_hash_v2(&spec_bytes);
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
                            "{base}: SPEC HASH MISMATCH (spec_hash_v2 {} != the finalized \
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
                         spec_hash_v2 matches the finalized lease's resource_hash"
                    );
                    return match self.handler.on_verified_spec(verified).await {
                        Ok(()) => Ok(DeliveryOutcome::Handled),
                        Err(reason) => Ok(DeliveryOutcome::Refused(format!(
                            "deploy hook refused: {reason}"
                        ))),
                    };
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
            return Ok(DeliveryOutcome::Refused(format!(
                "no candidate delivered a matching spec; per-candidate failures: {} -- \
                 refusing (the lease stays tracked until the DeploymentTimeout abandons it)",
                failures.join("; ")
            )));
        }
        Ok(DeliveryOutcome::Nothing)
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

    /// One mailbox's answer for this lease.
    async fn fetch_envelope(&self, base: &str, lease_id: u64) -> Result<Fetch, ChainError> {
        let url = format!("{base}/envelopes/{lease_id}");
        let mut response = match self.http.get(&url).send().await {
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
                // Bounded body: the ADR's 256 KiB cap, enforced while
                // streaming (an unbounded .bytes() on an untrusted server
                // is exactly the exhaustion this bound exists to prevent).
                let mut body = Vec::new();
                loop {
                    match response.chunk().await {
                        Ok(Some(chunk)) => {
                            body.extend_from_slice(&chunk);
                            if body.len() > MAX_ENVELOPE_BYTES {
                                return Ok(Fetch::Unusable(format!(
                                    "envelope exceeds the {}-byte bound (ADR-045 §4)",
                                    MAX_ENVELOPE_BYTES
                                )));
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            return Ok(Fetch::Unusable(format!(
                                "mailbox {base}: body read failed: {error}"
                            )));
                        }
                    }
                }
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
                "mailbox answered HTTP {other} for {url}"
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

/// Validates an operator-configured mailbox (or an on-chain locator's
/// content) as a base URL: `http://` + a host, no credentials, no query or
/// fragment. Returns the normalized base (trailing `/` trimmed). The
/// `https://` refusal is the named transport boundary (module doc): the
/// envelope's security does not ride the transport, and no implicit TLS
/// default is dialled (ADR-048's posture).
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
    if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "mailbox locator {raw:?} must be http://host[:port] with no credentials, \
             query, or fragment"
        ));
    }
    Ok(trimmed.to_string())
}

/// Strips a leading `http://` (case-insensitive), returning the remainder;
/// `None` for any other scheme (the caller names the refusal).
fn stripped_scheme(value: &str) -> Option<&str> {
    if value.len() >= 7 && value[..7].eq_ignore_ascii_case("http://") {
        Some(&value[7..])
    } else {
        None
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
