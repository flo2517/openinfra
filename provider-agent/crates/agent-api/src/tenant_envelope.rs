//! ADR-039 Amendment 3: the Agent's twin of the Go reader's envelope, lease,
//! scope and TENANT_REQUESTED rules (`control-plane/internal/tenantcall`):
//! extrinsic envelope, lease record, runtime rows, schedule version and scope,
//! and the terminal-block check. Pinned by the same committed captured fixture
//! that the Go side reads.

use crate::tenant_call::Account;

/// Pallet indexes and call indexes, as the runtime encodes them.
pub const PALLET_LEASE: u8 = 12;
pub const PALLET_SCHEDULING: u8 = 19;
pub const CALL_SCHEDULE_WORKLOAD: u8 = 0;
pub const CALL_REQUEST_COMPLETION: u8 = 2;

/// Runtime rows: spec 29 / tx 18 (the committed fixtures) and spec 32 / tx 21
/// (main after #721). Any other version is refused.
pub const SUPPORTED_RUNTIMES: &[(u32, u32)] = &[(29, 18), (32, 21)];

pub const LEASE_RECORD_LEN: usize = 32 + 32 + 32 + 4 + 4 + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    Unknown(&'static str),
}

/// Refuses a runtime version that is not a row in `SUPPORTED_RUNTIMES`.
pub fn check_runtime(spec: u32, tx: u32) -> Result<(), EnvelopeError> {
    if SUPPORTED_RUNTIMES.contains(&(spec, tx)) {
        Ok(())
    } else {
        Err(EnvelopeError::Unknown("runtime version"))
    }
}

/// Reads a SCALE compact integer; returns the value and the bytes it used.
pub fn read_compact(b: &[u8]) -> Result<(u64, usize), EnvelopeError> {
    let first = *b
        .first()
        .ok_or(EnvelopeError::Unknown("compact is empty"))?;
    match first & 0b11 {
        0b00 => Ok(((first >> 2) as u64, 1)),
        0b01 => {
            let v = u16::from_le_bytes(take::<2>(b)?);
            Ok(((v >> 2) as u64, 2))
        }
        0b10 => {
            let v = u32::from_le_bytes(take::<4>(b)?);
            Ok(((v >> 2) as u64, 4))
        }
        _ => {
            let n = (first >> 2) as usize + 4;
            if n > 8 || b.len() < 1 + n {
                return Err(EnvelopeError::Unknown(
                    "big compact unsupported or truncated",
                ));
            }
            let mut v = [0u8; 8];
            v[..n].copy_from_slice(&b[1..1 + n]);
            Ok((u64::from_le_bytes(v), 1 + n))
        }
    }
}

fn take<const N: usize>(b: &[u8]) -> Result<[u8; N], EnvelopeError> {
    b.get(..N)
        .ok_or(EnvelopeError::Unknown("truncated"))?
        .try_into()
        .map_err(|_| EnvelopeError::Unknown("truncated"))
}

/// One decoded signed extrinsic: the signer, the mortal era, nonce, tip and call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedExtrinsic {
    pub signer: Account,
    pub era: [u8; 2],
    pub nonce: u64,
    pub tip: u64,
    pub call: Vec<u8>,
}

/// Reads one length-prefixed signed extrinsic in the Agent's own layout
/// (`agent-chain` codec `build_signed_extrinsic`). Anything else is refused:
/// version byte 0x84, MultiAddress::Id signer, Ed25519, mortal era.
pub fn decode_signed_extrinsic(ext: &[u8]) -> Result<SignedExtrinsic, EnvelopeError> {
    let (length, used) = read_compact(ext)?;
    let body = &ext[used..];
    if body.len() as u64 != length {
        return Err(EnvelopeError::Unknown("length prefix"));
    }
    if body.len() < 1 + 1 + 32 + 1 + 64 + 2 {
        return Err(EnvelopeError::Unknown("too short"));
    }
    if body[0] != 0x84 {
        return Err(EnvelopeError::Unknown("version byte"));
    }
    if body[1] != 0x00 {
        return Err(EnvelopeError::Unknown("signer is not MultiAddress::Id"));
    }
    let mut signer = [0u8; 32];
    signer.copy_from_slice(&body[2..34]);
    if body[34] != 0x00 {
        return Err(EnvelopeError::Unknown("signature is not Ed25519"));
    }
    let rest = &body[99..];
    if rest[0] == 0x00 {
        return Err(EnvelopeError::Unknown("immortal era"));
    }
    let era = [rest[0], rest[1]];
    let rest = &rest[2..];
    let (nonce, n) = read_compact(rest)?;
    let rest = &rest[n..];
    let (tip, n) = read_compact(rest)?;
    let call = rest[n..].to_vec();
    if call.len() < 2 {
        return Err(EnvelopeError::Unknown("call too short"));
    }
    Ok(SignedExtrinsic {
        signer: Account(signer),
        era,
        nonce,
        tip,
        call,
    })
}

/// The lease a `request_completion` call names; `None` for any other call.
pub fn lease_completion(call: &[u8]) -> Result<Option<u64>, EnvelopeError> {
    if call.len() < 2 || call[0] != PALLET_LEASE || call[1] != CALL_REQUEST_COMPLETION {
        return Ok(None);
    }
    if call.len() != 2 + 8 {
        return Err(EnvelopeError::Unknown("request_completion arguments"));
    }
    Ok(Some(u64::from_le_bytes(take::<8>(&call[2..])?)))
}

/// The first argument of a `schedule_workload` call; `None` for any other call.
pub fn scheduled_resource_hash(call: &[u8]) -> Result<Option<[u8; 32]>, EnvelopeError> {
    if call.len() < 2 || call[0] != PALLET_SCHEDULING || call[1] != CALL_SCHEDULE_WORKLOAD {
        return Ok(None);
    }
    if call.len() < 2 + 32 {
        return Err(EnvelopeError::Unknown("schedule_workload truncated"));
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&call[2..34]);
    Ok(Some(h))
}

/// spec_version of a `schedule_workload` call. The walk follows the argument
/// order: hash, profile u8, requirements (u32, u64, u64), constraints (compact
/// length + zone bytes, u16, bool), duration u32, then spec_version u8.
pub fn schedule_version(call: &[u8]) -> Result<u8, EnvelopeError> {
    if call.len() < 2 || call[0] != PALLET_SCHEDULING || call[1] != CALL_SCHEDULE_WORKLOAD {
        return Err(EnvelopeError::Unknown("not a schedule_workload call"));
    }
    let mut p = 2 + 32 + 1 + (4 + 8 + 8);
    if call.len() < p {
        return Err(EnvelopeError::Unknown("truncated at requirements"));
    }
    let (zone_len, n) = read_compact(&call[p..])?;
    p += n;
    if ((call.len() - p) as u64) < zone_len {
        return Err(EnvelopeError::Unknown("required_zone truncated"));
    }
    p += zone_len as usize + 2 + 1 + 4;
    call.get(p)
        .copied()
        .ok_or(EnvelopeError::Unknown("truncated before spec_version"))
}

/// A lease record as the chain stores it (block numbers at u32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub provider: Account,
    pub consumer: Account,
    pub resource_hash: [u8; 32],
    pub start: u32,
    pub end: u32,
    pub state: u8,
}

pub const LEASE_STATE_COMPLETED: u8 = 2;

/// Decodes one Leases value. Any other length, or a state index the reader
/// does not know, is refused.
pub fn decode_lease(b: &[u8]) -> Result<Lease, EnvelopeError> {
    if b.len() != LEASE_RECORD_LEN {
        return Err(EnvelopeError::Unknown("lease record length"));
    }
    let state = b[104];
    if state > 4 {
        return Err(EnvelopeError::Unknown("lease state"));
    }
    Ok(Lease {
        provider: Account(take::<32>(&b[0..])?),
        consumer: Account(take::<32>(&b[32..])?),
        resource_hash: take::<32>(&b[64..])?,
        start: u32::from_le_bytes(take::<4>(&b[96..])?),
        end: u32::from_le_bytes(take::<4>(&b[100..])?),
        state,
    })
}

/// TENANT_REQUESTED (B4): the lease is Completed, its terminal block is at or
/// before the anchor, and that block holds the consumer's direct call.
pub fn tenant_requested_holds(
    lease: &Lease,
    terminal_block: u32,
    anchor_block: u32,
    in_terminal_block: crate::tenant_call::Result,
) -> bool {
    lease.state == LEASE_STATE_COMPLETED
        && terminal_block <= anchor_block
        && in_terminal_block == crate::tenant_call::Result::Found
}

/// One schedule call from a block, with the fields the scope rule reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleCall {
    pub signer: Account,
    pub hash: [u8; 32],
    pub version: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    NotVerified,
    TenantSigned,
    Custodial,
}

/// ADR-039 Amendment 3, rule 1. Order-independent; a bridge signer forces
/// custodial.
pub fn schedule_scope(
    calls: &[ScheduleCall],
    hash: &[u8; 32],
    consumer: &Account,
    bridge: Option<&Account>,
) -> Scope {
    let matched: Vec<&ScheduleCall> = calls
        .iter()
        .filter(|c| &c.hash == hash && &c.signer == consumer)
        .collect();
    if matched.len() != 1 {
        return Scope::NotVerified;
    }
    if bridge.is_some_and(|b| &matched[0].signer == b) {
        return Scope::Custodial;
    }
    match matched[0].version {
        2 => Scope::TenantSigned,
        1 => Scope::Custodial,
        _ => Scope::NotVerified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant_call::{find_completion, Call, Extrinsic, Result as TcResult};

    const LEASES_VALUE: &str =
        include_str!("../../../../control-plane/internal/tenantcall/testdata/k9/leases-value.json");
    const COMPLETION_BLOCK: &str = include_str!(
        "../../../../control-plane/internal/tenantcall/testdata/k9/completion-block.json"
    );
    const SCHEDULE_BLOCK: &str = include_str!(
        "../../../../control-plane/internal/tenantcall/testdata/k9/schedule-block.json"
    );

    /// SCALE compact encoding of a length, one, two or four byte modes.
    fn compact_len(n: usize) -> Vec<u8> {
        if n < 1 << 6 {
            vec![(n << 2) as u8]
        } else if n < 1 << 14 {
            (((n << 2) | 0b01) as u16).to_le_bytes().to_vec()
        } else {
            (((n << 2) | 0b10) as u32).to_le_bytes().to_vec()
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s.trim_start_matches("0x")).expect("fixture hex")
    }

    fn block_extrinsics(json: &str) -> Vec<Vec<u8>> {
        let v: serde_json::Value = serde_json::from_str(json).expect("fixture json");
        v["extrinsics"]
            .as_array()
            .expect("extrinsics")
            .iter()
            .map(|e| unhex(e.as_str().expect("hex string")))
            .collect()
    }

    /// The captured Leases value: 105 bytes, Completed, start 284, end 20284.
    #[test]
    fn the_captured_lease_decodes_as_completed() {
        let v: serde_json::Value = serde_json::from_str(LEASES_VALUE).unwrap();
        let raw = unhex(v["value"].as_str().unwrap());
        let lease = decode_lease(&raw).unwrap();
        assert_eq!(raw.len(), LEASE_RECORD_LEN);
        assert_eq!(lease.state, LEASE_STATE_COMPLETED);
        assert_eq!((lease.start, lease.end), (284, 20284));
        assert_eq!(
            lease.consumer.0.to_vec(),
            unhex(v["consumer"].as_str().unwrap())
        );
    }

    #[test]
    fn a_lease_of_unknown_length_or_state_is_refused() {
        assert!(decode_lease(&[0u8; LEASE_RECORD_LEN - 1]).is_err());
        let mut bad = vec![0u8; LEASE_RECORD_LEN];
        bad[104] = 9;
        assert!(decode_lease(&bad).is_err());
    }

    #[test]
    fn only_the_two_runtime_rows_are_accepted() {
        assert!(check_runtime(29, 18).is_ok());
        assert!(check_runtime(32, 21).is_ok());
        assert!(check_runtime(33, 21).is_err());
    }

    #[test]
    fn a_signed_v4_envelope_round_trips_in_the_agents_layout() {
        // Built the way codec.rs does: compact length, 0x84, signer, Ed25519, signature, extra, call.
        let call = [
            PALLET_LEASE,
            CALL_REQUEST_COMPLETION,
            7,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let mut body = vec![0x84, 0x00];
        body.extend_from_slice(&[0xC0; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0u8; 64]);
        body.extend_from_slice(&[0x65, 0x02, 3 << 2, 0]);
        body.extend_from_slice(&call);
        let mut ext = compact_len(body.len());
        ext.extend_from_slice(&body);
        let d = decode_signed_extrinsic(&ext).unwrap();
        assert_eq!(d.signer, Account([0xC0; 32]));
        assert_eq!(d.nonce, 3);
        assert_eq!(lease_completion(&d.call).unwrap(), Some(7));
    }

    #[test]
    fn an_immortal_era_and_an_unknown_version_are_refused() {
        let call = [
            PALLET_LEASE,
            CALL_REQUEST_COMPLETION,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let mut body = vec![0x84, 0x00];
        body.extend_from_slice(&[0xC0; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0u8; 64]);
        body.extend_from_slice(&[0x00, 0x00, 0, 0]);
        body.extend_from_slice(&call);
        let mut ext = compact_len(body.len());
        ext.extend_from_slice(&body);
        assert!(decode_signed_extrinsic(&ext).is_err());
        ext[2] = 0x04;
        assert!(decode_signed_extrinsic(&ext).is_err());
    }

    /// The captured completion block gives Found for the consumer; the
    /// captured terminal block gives TENANT_REQUESTED. Same as the Go test.
    #[test]
    fn the_captured_completion_block_gives_tenant_requested() {
        let v: serde_json::Value = serde_json::from_str(LEASES_VALUE).unwrap();
        let lease = decode_lease(&unhex(v["value"].as_str().unwrap())).unwrap();
        let lease_id = v["lease_id"].as_u64().unwrap();
        let mut block = Vec::new();
        for raw in block_extrinsics(COMPLETION_BLOCK) {
            let Ok(d) = decode_signed_extrinsic(&raw) else {
                continue;
            };
            if let Some(l) = lease_completion(&d.call).unwrap() {
                block.push(Extrinsic {
                    signer: d.signer,
                    wrapper: String::new(),
                    identity: Account([0u8; 32]),
                    inner: None,
                    outer: Some(Call {
                        name: crate::tenant_call::COMPLETION_CALL.into(),
                        lease: l,
                    }),
                });
            }
        }
        assert_eq!(
            find_completion(&block, &lease.consumer, lease_id),
            TcResult::Found
        );
        assert!(tenant_requested_holds(&lease, 301, 301, TcResult::Found));
        assert!(!tenant_requested_holds(&lease, 302, 301, TcResult::Found));
    }

    /// The captured schedule block: one version 2 call for the lease's hash,
    /// signed by the consumer, so the scope is tenant-signed.
    #[test]
    fn the_captured_schedule_block_gives_tenant_signed_scope() {
        let v: serde_json::Value = serde_json::from_str(LEASES_VALUE).unwrap();
        let lease = decode_lease(&unhex(v["value"].as_str().unwrap())).unwrap();
        let mut calls = Vec::new();
        for raw in block_extrinsics(SCHEDULE_BLOCK) {
            let Ok(d) = decode_signed_extrinsic(&raw) else {
                continue;
            };
            if let Some(h) = scheduled_resource_hash(&d.call).unwrap() {
                calls.push(ScheduleCall {
                    signer: d.signer,
                    hash: h,
                    version: schedule_version(&d.call).unwrap(),
                });
            }
        }
        assert_eq!(
            schedule_scope(&calls, &lease.resource_hash, &lease.consumer, None),
            Scope::TenantSigned
        );
        assert_eq!(
            schedule_scope(
                &calls,
                &lease.resource_hash,
                &lease.consumer,
                Some(&lease.consumer)
            ),
            Scope::Custodial
        );
    }

    #[test]
    fn the_committed_schedule_fixture_gives_version_2() {
        let b = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../agent-chain/testdata/runtime-fixtures/call_schedule_workload.bin"
        ))
        .unwrap();
        assert_eq!(schedule_version(&b).unwrap(), 2);
    }

    #[test]
    fn zero_or_two_calls_are_not_verified() {
        let h = [0x33; 32];
        let c = Account([0x22; 32]);
        assert_eq!(schedule_scope(&[], &h, &c, None), Scope::NotVerified);
        let two = vec![
            ScheduleCall {
                signer: c.clone(),
                hash: h,
                version: 1,
            },
            ScheduleCall {
                signer: c.clone(),
                hash: h,
                version: 2,
            },
        ];
        assert_eq!(schedule_scope(&two, &h, &c, None), Scope::NotVerified);
    }
}
