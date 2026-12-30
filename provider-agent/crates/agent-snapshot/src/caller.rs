//! The snapshot order caller (ADR-057 Amendment 4 and its addition of 2022-12-22).
//!
//! An order is admitted only when every rule holds. The rules here are the ones the
//! Agent applies before it reads a volume and that Amendment 4 does not already cover:
//! the tenant binding stored in the workload record, the finalized lease's consumer
//! and liveness, and one pass at a time per volume. The order's own checks (key,
//! target, expiry, signature) are `order::verify_order`, and the replay rule is the
//! ledger's; the caller runs both. Nothing here reads the chain or writes the ledger:
//! the caller passes in the lease facts it read at a finalized block.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use crate::ledger::ReplayLedger;
use crate::order::{check_replay, verify_order, Expected, OrderError, SnapshotOrder};

/// What the Agent stored in the workload record when the spec was delivered: the
/// tenant key it verified against the lease, the consumer account that delivery was
/// checked against, and the lease's own identifiers. A record delivered before this
/// rule holds none of them, so it has no binding and its orders are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantBinding {
    pub lease_id: u64,
    pub volume_id: [u8; 32],
    pub volume_name: String,
    pub workload_id: String,
    pub tenant_key: Vec<u8>,
    pub consumer: [u8; 32],
}

/// The Agent's own identity for the chain and provider an order names.
#[derive(Clone, Copy, Debug)]
pub struct AgentIdentity {
    pub chain_genesis: [u8; 32],
    pub provider_id: [u8; 32],
}

/// The finalized lease, read at the block the order is judged at.
#[derive(Clone, Copy, Debug)]
pub struct LeaseFacts {
    pub consumer: [u8; 32],
    pub live: bool,
    pub assigned_here: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The record was delivered before the binding existed.
    NoBinding,
    /// The record holds no tenant key: a push-path record, a record made before the
    /// verified spec arrived, or an empty stored key. Such a record never takes orders.
    NoTenantKey,
    /// The finalized lease is not live at the block the order is judged at.
    LeaseNotLive,
    /// The finalized lease is not assigned to this provider.
    NotAssignedHere,
    /// The lease's consumer is no longer the account the delivery was checked against.
    ConsumerChanged,
    /// The order's own checks failed (key, target, expiry, signature).
    Order(OrderError),
    /// A pass on this volume is running. Not queued: the tenant may send the order again.
    VolumeBusy,
    /// The lease had a pass started less than the minimum interval ago. Temporary.
    TooSoon { next_block: u64 },
}

/// The tenant key a record can bind orders to. A record without a key, or with an
/// empty one, has no key to check an order against, so it gets no binding.
pub fn binding_key(record_key: Option<&[u8]>) -> Option<Vec<u8>> {
    record_key.filter(|k| !k.is_empty()).map(<[u8]>::to_vec)
}

/// Admits an order against the record's binding and the finalized lease facts. On
/// success the caller runs the replay check and the pass with the record's workload
/// and volume, never the order's. Every refusal here is temporary: nothing is written.
pub fn admit<'a>(
    order: &SnapshotOrder,
    binding: Option<&'a TenantBinding>,
    lease: &LeaseFacts,
    identity: &AgentIdentity,
    now_block: u64,
) -> Result<&'a TenantBinding, Refusal> {
    let binding = binding.ok_or(Refusal::NoBinding)?;
    if binding.tenant_key.is_empty() {
        return Err(Refusal::NoTenantKey);
    }
    if !lease.live {
        return Err(Refusal::LeaseNotLive);
    }
    if !lease.assigned_here {
        return Err(Refusal::NotAssignedHere);
    }
    if lease.consumer != binding.consumer {
        return Err(Refusal::ConsumerChanged);
    }
    verify_order(
        order,
        &Expected {
            chain_genesis: identity.chain_genesis,
            provider_id: identity.provider_id,
            lease_id: binding.lease_id,
            volume_id: binding.volume_id,
            lease_tenant_key: &binding.tenant_key,
            now_block,
        },
    )
    .map_err(Refusal::Order)?;
    Ok(binding)
}

/// At least `min_blocks` finalized blocks between two passes of one lease, so one
/// tenant cannot keep the Agent reading its volume. Recorded when a pass starts.
pub struct LeaseCooldown {
    min_blocks: u64,
    last_start: BTreeMap<u64, u64>,
}

impl LeaseCooldown {
    pub fn new(min_blocks: u64) -> Self {
        Self {
            min_blocks,
            last_start: BTreeMap::new(),
        }
    }

    pub fn check(&self, lease_id: u64, now_block: u64) -> Result<(), Refusal> {
        match self.last_start.get(&lease_id) {
            Some(&last) if now_block < last.saturating_add(self.min_blocks) => {
                Err(Refusal::TooSoon {
                    next_block: last.saturating_add(self.min_blocks),
                })
            }
            _ => Ok(()),
        }
    }

    pub fn record(&mut self, lease_id: u64, now_block: u64) {
        self.last_start.insert(lease_id, now_block);
    }
}

/// Orders waiting for the Agent, served round-robin by tenant so that one tenant's
/// backlog cannot starve another tenant's order.
pub struct FairQueue<T> {
    turn: VecDeque<[u8; 32]>,
    by_tenant: BTreeMap<[u8; 32], VecDeque<T>>,
}

impl<T> Default for FairQueue<T> {
    fn default() -> Self {
        Self {
            turn: VecDeque::new(),
            by_tenant: BTreeMap::new(),
        }
    }
}

impl<T> FairQueue<T> {
    pub fn push(&mut self, tenant: [u8; 32], item: T) {
        let queue = self.by_tenant.entry(tenant).or_default();
        if queue.is_empty() {
            self.turn.push_back(tenant);
        }
        queue.push_back(item);
    }

    /// The next order: the first tenant in turn gives one order, then goes to the back.
    pub fn pop_next(&mut self) -> Option<([u8; 32], T)> {
        let tenant = self.turn.pop_front()?;
        let queue = self.by_tenant.get_mut(&tenant)?;
        let item = queue.pop_front()?;
        if queue.is_empty() {
            self.by_tenant.remove(&tenant);
        } else {
            self.turn.push_back(tenant);
        }
        Some((tenant, item))
    }

    pub fn len(&self) -> usize {
        self.by_tenant.values().map(VecDeque::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Why an admitted order did not produce a pass: a refusal before the volume is
/// read, or the pass's own error.
#[derive(Debug, PartialEq, Eq)]
pub enum ServeError<E> {
    Refused(Refusal),
    Pass(E),
}

/// Runs one order through every rule, in the order the ADR gives, then the pass.
/// Admission (binding, lease, order checks, consumer), the replay check, the
/// per-lease interval and the volume lock come before the pass. The interval is
/// recorded only when the pass starts, so a refused order does not use the slot.
#[allow(clippy::too_many_arguments)]
pub fn serve<T, E>(
    order: &SnapshotOrder,
    binding: Option<&TenantBinding>,
    lease: &LeaseFacts,
    identity: &AgentIdentity,
    now_block: u64,
    ledger: &dyn ReplayLedger,
    cooldown: &mut LeaseCooldown,
    locks: &VolumeLocks,
    pass: impl FnOnce(&TenantBinding) -> Result<T, E>,
) -> Result<T, ServeError<E>> {
    let binding = admit(order, binding, lease, identity, now_block).map_err(ServeError::Refused)?;
    check_replay(ledger, order).map_err(|e| ServeError::Refused(Refusal::Order(e)))?;
    cooldown
        .check(order.lease_id, now_block)
        .map_err(ServeError::Refused)?;
    let _guard = locks
        .try_take(&binding.volume_name)
        .map_err(ServeError::Refused)?;
    cooldown.record(order.lease_id, now_block);
    pass(binding).map_err(ServeError::Pass)
}

/// Domain prefix of the order's volume id: sha256 of this prefix and the Cinder volume
/// UUID text. The tenant's client must compute the same value.
pub const VOLUME_ID_PREFIX: &[u8] = b"openinfra-volume-id-v1\0";

/// The order's volume id for a Cinder volume UUID (see [`VOLUME_ID_PREFIX`]).
pub fn volume_id_of(volume_uuid: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(VOLUME_ID_PREFIX);
    h.update(volume_uuid.as_bytes());
    h.finalize().into()
}

/// The lease facts the caller needs, from the finalized lease read. A lease is live only when
/// it is Active and the finalized block is before its end (SO7): an Active lease past its end
/// takes no orders. A lease that is absent is not live; a lease of another provider is not
/// assigned here. `lease_end` is the lease's `end` field, a block number.
pub fn facts_from_view(
    view: Option<&agent_core::callerauth::LeaseView>,
    provider_id: [u8; 32],
    lease_end: u64,
    now_block: u64,
) -> LeaseFacts {
    match view {
        None => LeaseFacts {
            consumer: [0; 32],
            live: false,
            assigned_here: false,
        },
        Some(v) => LeaseFacts {
            consumer: v.consumer,
            live: v.active && now_block < lease_end,
            assigned_here: v.provider == provider_id,
        },
    }
}

/// The canonical form of a UUID: 36 characters, lower-case hex, hyphens at 8, 13, 18 and 23
/// (SO9). The volume id hashes this text, so only one spelling of a UUID may name a volume.
pub fn is_canonical_uuid(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

/// The binding of one workload, from its record. `None` (every order refused) when the
/// record has no consumer account, no usable tenant key, no single volume, or a lease id
/// that is not a number.
pub fn binding_from_record(
    lease_id: &str,
    workload_id: &str,
    tenant: Option<[u8; 32]>,
    record_key: Option<&[u8]>,
    volume_uuid: Option<&str>,
) -> Option<TenantBinding> {
    // Only the canonical spelling: no sign, no space, no leading zero.
    let lease_id = crate::discovery::parse_lease_id(lease_id)?;
    let consumer = tenant?;
    let tenant_key = binding_key(record_key)?;
    let uuid = volume_uuid.filter(|u| is_canonical_uuid(u))?;
    Some(TenantBinding {
        lease_id,
        volume_id: volume_id_of(uuid),
        volume_name: format!("openinfra-volume-{uuid}"),
        workload_id: workload_id.to_string(),
        tenant_key,
        consumer,
    })
}

/// One pass at a time per volume. A second order for a busy volume is refused.
#[derive(Default)]
pub struct VolumeLocks {
    busy: Mutex<BTreeSet<String>>,
}

/// Holds one volume for one pass. Released on drop, so a panic cannot leave it busy.
pub struct VolumeGuard<'a> {
    locks: &'a VolumeLocks,
    name: String,
}

impl VolumeLocks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_take(&self, name: &str) -> Result<VolumeGuard<'_>, Refusal> {
        let mut busy = self.busy.lock().unwrap_or_else(|p| p.into_inner());
        if !busy.insert(name.to_owned()) {
            return Err(Refusal::VolumeBusy);
        }
        Ok(VolumeGuard {
            locks: self,
            name: name.to_owned(),
        })
    }
}

impl Drop for VolumeGuard<'_> {
    fn drop(&mut self) {
        let mut busy = self.locks.busy.lock().unwrap_or_else(|p| p.into_inner());
        busy.remove(&self.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::order::ORDER_CONTEXT;
    use agent_core::composite::{CompositeKeyPair, ParamSet};

    struct Tenant {
        key: CompositeKeyPair,
    }

    impl Tenant {
        fn new() -> Self {
            Self {
                key: CompositeKeyPair::generate(ParamSet::Composite65).unwrap(),
            }
        }

        fn sign(&self, mut order: SnapshotOrder) -> SnapshotOrder {
            order.tenant_public_key = self.key.public_key();
            order.signature = self
                .key
                .sign(ORDER_CONTEXT, &order.signed_message())
                .unwrap();
            order
        }
    }

    const CHAIN: [u8; 32] = [1; 32];
    const PROVIDER: [u8; 32] = [2; 32];
    const CONSUMER: [u8; 32] = [3; 32];
    const VOLUME: [u8; 32] = [4; 32];
    const NOW: u64 = 1_000;

    fn identity() -> AgentIdentity {
        AgentIdentity {
            chain_genesis: CHAIN,
            provider_id: PROVIDER,
        }
    }

    fn live() -> LeaseFacts {
        LeaseFacts {
            consumer: CONSUMER,
            live: true,
            assigned_here: true,
        }
    }

    fn binding(tenant: &Tenant) -> TenantBinding {
        TenantBinding {
            lease_id: 7,
            volume_id: VOLUME,
            volume_name: "pg-data".into(),
            workload_id: "w1".into(),
            tenant_key: tenant.key.public_key(),
            consumer: CONSUMER,
        }
    }

    fn order(lease_id: u64) -> SnapshotOrder {
        SnapshotOrder {
            chain_genesis: CHAIN,
            provider_id: PROVIDER,
            lease_id,
            volume_id: VOLUME,
            snapshot_id: [9; 32],
            sequence: 1,
            consistency: crate::order::CONSISTENCY_CRASH,
            expires_at_block: NOW + 10,
            dek_wrapper: vec![5; 16],
            tenant_public_key: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[test]
    fn a_valid_order_is_admitted_against_the_record_binding() {
        let tenant = Tenant::new();
        let b = binding(&tenant);
        let o = tenant.sign(order(7));
        let admitted = admit(&o, Some(&b), &live(), &identity(), NOW).unwrap();
        assert_eq!(admitted.workload_id, "w1");
    }

    #[test]
    fn a_record_without_a_binding_refuses_every_order() {
        let tenant = Tenant::new();
        let o = tenant.sign(order(7));
        assert_eq!(
            admit(&o, None, &live(), &identity(), NOW).unwrap_err(),
            Refusal::NoBinding
        );
    }

    #[test]
    fn a_binding_with_an_empty_key_refuses_every_order() {
        let tenant = Tenant::new();
        let mut b = binding(&tenant);
        b.tenant_key.clear();
        let o = tenant.sign(order(7));
        assert_eq!(
            admit(&o, Some(&b), &live(), &identity(), NOW).unwrap_err(),
            Refusal::NoTenantKey
        );
    }

    #[test]
    fn a_record_without_a_stored_key_gets_no_binding_key() {
        // Push-path, pre-spec and old records never store a key.
        assert_eq!(binding_key(None), None);
    }

    #[test]
    fn an_empty_stored_key_is_treated_as_no_key() {
        assert_eq!(binding_key(Some(&[])), None);
    }

    #[test]
    fn a_stored_key_becomes_the_binding_key_unchanged() {
        let key = [7u8; 1984];
        assert_eq!(binding_key(Some(&key)), Some(key.to_vec()));
    }

    #[test]
    fn a_lease_that_is_not_live_refuses_the_order_temporarily() {
        let tenant = Tenant::new();
        let b = binding(&tenant);
        let o = tenant.sign(order(7));
        let mut lease = live();
        lease.live = false;
        assert_eq!(
            admit(&o, Some(&b), &lease, &identity(), NOW).unwrap_err(),
            Refusal::LeaseNotLive
        );
    }

    #[test]
    fn a_lease_assigned_to_another_provider_refuses_the_order() {
        let tenant = Tenant::new();
        let b = binding(&tenant);
        let o = tenant.sign(order(7));
        let mut lease = live();
        lease.assigned_here = false;
        assert_eq!(
            admit(&o, Some(&b), &lease, &identity(), NOW).unwrap_err(),
            Refusal::NotAssignedHere
        );
    }

    #[test]
    fn a_changed_consumer_refuses_the_order() {
        let tenant = Tenant::new();
        let b = binding(&tenant);
        let o = tenant.sign(order(7));
        let mut lease = live();
        lease.consumer = [0xee; 32];
        assert_eq!(
            admit(&o, Some(&b), &lease, &identity(), NOW).unwrap_err(),
            Refusal::ConsumerChanged
        );
    }

    #[test]
    fn an_order_signed_by_another_key_is_refused_by_the_order_checks() {
        let tenant = Tenant::new();
        let other = Tenant::new();
        let b = binding(&tenant);
        let o = other.sign(order(7));
        assert_eq!(
            admit(&o, Some(&b), &live(), &identity(), NOW).unwrap_err(),
            Refusal::Order(OrderError::WrongTenant)
        );
    }

    #[test]
    fn an_order_for_another_lease_is_refused_as_a_wrong_target() {
        let tenant = Tenant::new();
        let b = binding(&tenant);
        let o = tenant.sign(order(8));
        assert_eq!(
            admit(&o, Some(&b), &live(), &identity(), NOW).unwrap_err(),
            Refusal::Order(OrderError::WrongTarget)
        );
    }

    #[test]
    fn a_second_order_for_a_busy_volume_is_refused_until_the_first_pass_ends() {
        let locks = VolumeLocks::new();
        let first = locks.try_take("pg-data").unwrap();
        assert!(matches!(
            locks.try_take("pg-data"),
            Err(Refusal::VolumeBusy)
        ));
        assert!(
            locks.try_take("other").is_ok(),
            "another volume was blocked"
        );
        drop(first);
        assert!(locks.try_take("pg-data").is_ok(), "the volume stayed busy");
    }
}

#[cfg(test)]
mod adapter_tests {
    use super::*;
    use agent_core::callerauth::{LeaseView, LeaseViewState};

    const PROVIDER: [u8; 32] = [2; 32];
    const OTHER: [u8; 32] = [9; 32];
    const CONSUMER: [u8; 32] = [3; 32];
    const UUID: &str = "6f1d2c3a-0000-4000-8000-000000000001";

    fn view(provider: [u8; 32], active: bool) -> LeaseView {
        let state = if active {
            LeaseViewState::Active
        } else {
            LeaseViewState::Ended
        };
        LeaseView::new(provider, CONSUMER, state)
    }

    #[test]
    fn the_volume_id_matches_the_shared_vectors() {
        // The vectors file is plain JSON with one uuid and one hex id per case. The two
        // values are read in order from the text; the file is checked in with the tests.
        let text = include_str!("../../../../sdk/vectors/snapshot-volume-id.json");
        let field = |name: &str, from: usize| -> (String, usize) {
            let key = format!("\"{name}\": \"");
            let at = text[from..].find(&key).expect("field") + from + key.len();
            let end = text[at..].find('"').expect("end") + at;
            (text[at..end].to_string(), end)
        };
        let mut at = 0;
        let mut count = 0;
        while let Some(found) = text[at..].find("\"volume_uuid\": \"") {
            let (uuid, after_uuid) = field("volume_uuid", at + found);
            let (want, after_hex) = field("volume_id_hex", after_uuid);
            let got: String = volume_id_of(&uuid)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(got, want, "uuid {uuid}");
            at = after_hex;
            count += 1;
        }
        assert!(count >= 3, "the vectors file has its cases");
    }

    #[test]
    fn an_active_lease_of_this_provider_before_its_end_is_live_and_assigned() {
        let f = facts_from_view(Some(&view(PROVIDER, true)), PROVIDER, 100, 50);
        assert_eq!(
            (f.consumer, f.live, f.assigned_here),
            (CONSUMER, true, true)
        );
    }

    #[test]
    fn an_inactive_lease_is_not_live() {
        let f = facts_from_view(Some(&view(PROVIDER, false)), PROVIDER, 100, 50);
        assert!(!f.live);
    }

    #[test]
    fn an_active_lease_past_its_end_is_not_live() {
        // SO7: Active alone is not enough; at the end block the lease is over.
        let at_end = facts_from_view(Some(&view(PROVIDER, true)), PROVIDER, 100, 100);
        let after = facts_from_view(Some(&view(PROVIDER, true)), PROVIDER, 100, 150);
        assert!(!at_end.live);
        assert!(!after.live);
    }

    #[test]
    fn a_lease_of_another_provider_is_not_assigned_here() {
        let f = facts_from_view(Some(&view(OTHER, true)), PROVIDER, 100, 50);
        assert!(!f.assigned_here);
    }

    #[test]
    fn a_missing_lease_is_neither_live_nor_assigned() {
        let f = facts_from_view(None, PROVIDER, 100, 50);
        assert!(!f.live && !f.assigned_here);
    }

    #[test]
    fn a_full_record_gives_a_binding_with_the_volume_name_and_id() {
        let key = vec![7u8; 1984];
        let b = binding_from_record("7", "w1", Some(CONSUMER), Some(&key), Some(UUID)).unwrap();
        assert_eq!(b.lease_id, 7);
        assert_eq!(b.volume_name, format!("openinfra-volume-{UUID}"));
        assert_eq!(b.volume_id, volume_id_of(UUID));
        assert_eq!(b.tenant_key, key);
    }

    #[test]
    fn a_record_without_a_tenant_key_gets_no_binding() {
        assert!(binding_from_record("7", "w1", Some(CONSUMER), None, Some(UUID)).is_none());
    }

    #[test]
    fn a_record_with_an_empty_tenant_key_gets_no_binding() {
        assert!(binding_from_record("7", "w1", Some(CONSUMER), Some(&[]), Some(UUID)).is_none());
    }

    #[test]
    fn a_record_without_a_consumer_account_gets_no_binding() {
        assert!(binding_from_record("7", "w1", None, Some(&[1]), Some(UUID)).is_none());
    }

    #[test]
    fn a_record_without_a_single_volume_gets_no_binding() {
        assert!(binding_from_record("7", "w1", Some(CONSUMER), Some(&[1]), None).is_none());
    }

    #[test]
    fn a_volume_uuid_in_another_spelling_gets_no_binding() {
        for spelled in [
            "6F1D2C3A-0000-4000-8000-000000000001",
            "{6f1d2c3a-0000-4000-8000-000000000001}",
            "6f1d2c3a00004000800000000000000001",
            "urn:uuid:6f1d2c3a-0000-4000-8000-000000000001",
        ] {
            assert!(
                binding_from_record("7", "w1", Some(CONSUMER), Some(&[1]), Some(spelled)).is_none(),
                "{spelled}"
            );
        }
        assert!(is_canonical_uuid(UUID));
    }

    #[test]
    fn a_lease_id_that_is_not_a_number_gets_no_binding() {
        assert!(
            binding_from_record("seven", "w1", Some(CONSUMER), Some(&[1]), Some(UUID)).is_none()
        );
    }
}

#[cfg(test)]
mod serve_tests {
    use super::*;
    use crate::ledger::MemoryLedger;
    use crate::order::ORDER_CONTEXT;
    use agent_core::composite::{CompositeKeyPair, ParamSet};

    const CHAIN: [u8; 32] = [1; 32];
    const PROVIDER: [u8; 32] = [2; 32];
    const CONSUMER: [u8; 32] = [3; 32];
    const VOLUME: [u8; 32] = [4; 32];
    const NOW: u64 = 1_000;

    fn identity() -> AgentIdentity {
        AgentIdentity {
            chain_genesis: CHAIN,
            provider_id: PROVIDER,
        }
    }

    fn live() -> LeaseFacts {
        LeaseFacts {
            consumer: CONSUMER,
            live: true,
            assigned_here: true,
        }
    }

    fn tenant_key() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).unwrap()
    }

    fn binding(key: &CompositeKeyPair, lease_id: u64) -> TenantBinding {
        TenantBinding {
            lease_id,
            volume_id: VOLUME,
            volume_name: format!("vol-{lease_id}"),
            workload_id: "w1".into(),
            tenant_key: key.public_key(),
            consumer: CONSUMER,
        }
    }

    fn signed(key: &CompositeKeyPair, lease_id: u64, sequence: u64) -> SnapshotOrder {
        let mut o = SnapshotOrder {
            chain_genesis: CHAIN,
            provider_id: PROVIDER,
            lease_id,
            volume_id: VOLUME,
            snapshot_id: [9; 32],
            sequence,
            consistency: crate::order::CONSISTENCY_CRASH,
            expires_at_block: NOW + 500,
            dek_wrapper: vec![5; 16],
            tenant_public_key: key.public_key(),
            signature: Vec::new(),
        };
        o.signature = key.sign(ORDER_CONTEXT, &o.signed_message()).unwrap();
        o
    }

    #[test]
    fn an_admitted_order_runs_its_pass_once_and_records_the_interval() {
        let key = tenant_key();
        let b = binding(&key, 7);
        let ledger = MemoryLedger::default();
        let mut cooldown = LeaseCooldown::new(100);
        let locks = VolumeLocks::new();
        let o = signed(&key, 7, 1);
        let out = serve(
            &o,
            Some(&b),
            &live(),
            &identity(),
            NOW,
            &ledger,
            &mut cooldown,
            &locks,
            |_| Ok::<_, ()>(42),
        );
        assert_eq!(out, Ok(42));
        assert_eq!(
            cooldown.check(7, NOW + 1),
            Err(Refusal::TooSoon {
                next_block: NOW + 100
            })
        );
    }

    #[test]
    fn a_second_order_on_the_same_lease_inside_the_interval_is_refused() {
        let key = tenant_key();
        let b = binding(&key, 7);
        let ledger = MemoryLedger::default();
        let mut cooldown = LeaseCooldown::new(100);
        let locks = VolumeLocks::new();
        let first = signed(&key, 7, 1);
        serve(
            &first,
            Some(&b),
            &live(),
            &identity(),
            NOW,
            &ledger,
            &mut cooldown,
            &locks,
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let second = signed(&key, 7, 2);
        let out = serve(
            &second,
            Some(&b),
            &live(),
            &identity(),
            NOW + 99,
            &ledger,
            &mut cooldown,
            &locks,
            |_| Ok::<_, ()>(()),
        );
        assert_eq!(
            out,
            Err(ServeError::Refused(Refusal::TooSoon {
                next_block: NOW + 100
            }))
        );
    }

    #[test]
    fn a_refused_order_does_not_use_the_lease_interval() {
        let key = tenant_key();
        let b = binding(&key, 7);
        let ledger = MemoryLedger::default();
        let mut cooldown = LeaseCooldown::new(100);
        let locks = VolumeLocks::new();
        let mut bad = signed(&key, 7, 1);
        bad.signature[0] ^= 1;
        let out = serve(
            &bad,
            Some(&b),
            &live(),
            &identity(),
            NOW,
            &ledger,
            &mut cooldown,
            &locks,
            |_| Ok::<_, ()>(()),
        );
        assert!(matches!(out, Err(ServeError::Refused(Refusal::Order(_)))));
        assert!(cooldown.check(7, NOW).is_ok());
    }

    #[test]
    fn a_replayed_sequence_is_refused_before_the_interval_or_the_pass() {
        let key = tenant_key();
        let b = binding(&key, 7);
        let mut ledger = MemoryLedger::default();
        ledger.record(7, 5).unwrap();
        let mut cooldown = LeaseCooldown::new(100);
        let locks = VolumeLocks::new();
        let o = signed(&key, 7, 5);
        let mut ran = false;
        let out = serve(
            &o,
            Some(&b),
            &live(),
            &identity(),
            NOW,
            &ledger,
            &mut cooldown,
            &locks,
            |_| {
                ran = true;
                Ok::<_, ()>(())
            },
        );
        assert!(matches!(
            out,
            Err(ServeError::Refused(Refusal::Order(
                OrderError::Replay { .. }
            )))
        ));
        assert!(!ran);
    }

    #[test]
    fn an_order_for_a_busy_volume_is_refused_and_takes_no_interval() {
        let key = tenant_key();
        let b = binding(&key, 7);
        let ledger = MemoryLedger::default();
        let mut cooldown = LeaseCooldown::new(100);
        let locks = VolumeLocks::new();
        let _held = locks.try_take(&b.volume_name).unwrap();
        let o = signed(&key, 7, 1);
        let out = serve(
            &o,
            Some(&b),
            &live(),
            &identity(),
            NOW,
            &ledger,
            &mut cooldown,
            &locks,
            |_| Ok::<_, ()>(()),
        );
        assert_eq!(out, Err(ServeError::Refused(Refusal::VolumeBusy)));
        assert!(cooldown.check(7, NOW).is_ok());
    }

    #[test]
    fn the_interval_is_per_lease_not_global() {
        let mut cooldown = LeaseCooldown::new(100);
        cooldown.record(7, NOW);
        assert!(cooldown.check(8, NOW).is_ok());
        assert!(cooldown.check(7, NOW + 100).is_ok());
    }

    #[test]
    fn the_fair_queue_serves_tenants_in_turn_not_first_come() {
        let mut q = FairQueue::default();
        for n in 0..3 {
            q.push([1; 32], ("a", n));
        }
        q.push([2; 32], ("b", 0));
        q.push([2; 32], ("b", 1));
        let order: Vec<&str> = std::iter::from_fn(|| q.pop_next().map(|(_, (t, _))| t)).collect();
        assert_eq!(order, vec!["a", "b", "a", "b", "a"]);
        assert!(q.is_empty());
    }

    #[test]
    fn a_pass_error_is_reported_as_a_pass_error_not_a_refusal() {
        let key = tenant_key();
        let b = binding(&key, 7);
        let ledger = MemoryLedger::default();
        let mut cooldown = LeaseCooldown::new(100);
        let locks = VolumeLocks::new();
        let o = signed(&key, 7, 1);
        let out = serve(
            &o,
            Some(&b),
            &live(),
            &identity(),
            NOW,
            &ledger,
            &mut cooldown,
            &locks,
            |_| Err::<(), _>("disk"),
        );
        assert_eq!(out, Err(ServeError::Pass("disk")));
    }
}
