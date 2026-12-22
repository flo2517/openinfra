//! The snapshot order caller (ADR-057 Amendment 4 and its addition of 2022-12-22).
//!
//! An order is admitted only when every rule holds. The rules here are the ones the
//! Agent applies before it reads a volume and that Amendment 4 does not already cover:
//! the tenant binding stored in the workload record, the finalized lease's consumer
//! and liveness, and one pass at a time per volume. The order's own checks (key,
//! target, expiry, signature) are `order::verify_order`, and the replay rule is the
//! ledger's; the caller runs both. Nothing here reads the chain or writes the ledger:
//! the caller passes in the lease facts it read at a finalized block.

use std::collections::BTreeSet;
use std::sync::Mutex;

use crate::order::{verify_order, Expected, OrderError, SnapshotOrder};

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
