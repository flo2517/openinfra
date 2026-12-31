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
pub const SUPPORTED_RUNTIMES: &[(u32, u32)] = &[
    (29, 18),
    (32, 21),
    (33, 21),
    (34, 22),
    (35, 22),
    (36, 23),
    (37, 24),
    (38, 25),
    (39, 26),
    (40, 26),
    (41, 26),
    (42, 27),
    (43, 27),
    (44, 28),
    (45, 29),
    (46, 29),
    (47, 29),
    (48, 29),
    (49, 30),
    (50, 31),
];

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
    // 0x00 is Ed25519, 0x01 is Sr25519 (same 64 bytes); 0x02 (ECDSA) is refused.
    if body[34] != 0x00 && body[34] != 0x01 {
        return Err(EnvelopeError::Unknown("signature type"));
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
/// order: hash, profile u8, requirements (u32, u64, u64, and from spec 38 a
/// u8 GPU count), constraints (compact length + zone bytes, u16, bool),
/// duration u32, then spec_version u8.
pub fn schedule_version(spec: u32, call: &[u8]) -> Result<u8, EnvelopeError> {
    if call.len() < 2 || call[0] != PALLET_SCHEDULING || call[1] != CALL_SCHEDULE_WORKLOAD {
        return Err(EnvelopeError::Unknown("not a schedule_workload call"));
    }
    let mut p = 2 + 32 + 1 + (4 + 8 + 8) + usize::from(spec >= 38);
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

/// The three answers for TENANT_REQUESTED. `NotVerified` is the default, so an
/// error or an unread answer can never read as holds (security wiring note W6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Answer {
    #[default]
    NotVerified,
    Holds,
    Failed,
}

/// The answer for one lease at one anchor. The caller passes the result
/// `find_completion` gave for the terminal block.
pub fn tenant_requested_answer(
    lease: &Lease,
    terminal_block: u32,
    anchor_block: u32,
    in_terminal_block: crate::tenant_call::Result,
) -> Answer {
    if lease.state != LEASE_STATE_COMPLETED || terminal_block > anchor_block {
        return Answer::NotVerified;
    }
    match in_terminal_block {
        crate::tenant_call::Result::Found => Answer::Holds,
        crate::tenant_call::Result::NotFound => Answer::Failed,
        crate::tenant_call::Result::NotVerified => Answer::NotVerified,
    }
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

/// ADR-039 Amendment 3, rule 1. Order-independent; a consumer that is the bridge
/// is custodial.
pub fn schedule_scope(
    calls: &[ScheduleCall],
    hash: &[u8; 32],
    consumer: &Account,
    bridge: Option<&Account>,
) -> Scope {
    // Decided before any call is counted: a consumer that is the bridge is custodial.
    if bridge == Some(consumer) {
        return Scope::Custodial;
    }
    let matched: Vec<&ScheduleCall> = calls
        .iter()
        .filter(|c| &c.hash == hash && &c.signer == consumer)
        .collect();
    if matched.len() != 1 {
        return Scope::NotVerified;
    }
    match matched[0].version {
        2 => Scope::TenantSigned,
        1 => Scope::Custodial,
        _ => Scope::NotVerified,
    }
}

/// Wrapper names used by the block reader (ADR-039 Amendment 3, rule 4 and D6).
pub const WRAPPER_UNDECODABLE: &str = "undecodable";
pub const WRAPPER_UNKNOWN_CALL: &str = "unknown-call";

/// Pallet indexes of the spec 32 / tx 21 row whose calls never contain another
/// call (security review, R2b). Sudo (2) and Governance (21) take a call, so
/// they are not listed. Mirrors the Go list.
pub const NEVER_CARRIES_CALL_32_21: &[u8] =
    &[0, 1, 3, 4, 5, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];

/// True when no call of `pallet` can contain another call: the spec 32 list,
/// plus the pallets added since whose calls take plain values, each from the
/// spec it joins at: the mesh (22), bucket storage (23), the queue registry
/// (24), the write epoch (25), the gateways (26) and the authorities (28).
/// Mirrors the Go function.
fn never_carries_call(spec: u32, pallet: u8) -> bool {
    NEVER_CARRIES_CALL_32_21.contains(&pallet)
        || (pallet == 22 && spec >= 37)
        || ((23..=26).contains(&pallet) && spec >= 38)
        || (pallet == 28 && spec >= 49)
}

/// True for a bare (unsigned) extrinsic: the length prefix matches the body and
/// the version byte is exactly 0x04 or 0x05. Any other entry is not bare.
pub fn is_bare(raw: &[u8]) -> bool {
    match read_compact(raw) {
        Ok((length, used)) if used < raw.len() => {
            (raw.len() - used) as u64 == length && matches!(raw[used], 0x04 | 0x05)
        }
        _ => false,
    }
}

/// Turns a block's raw extrinsics into the reader's input for one lease and one
/// consumer, on the spec 32 / tx 21 row (the Go `ReadBlockFor`, security review R2b).
/// Rules, in order:
/// - request_completion: parsed, the consumer and this lease = direct; parsed
///   but another lease or signer = left out; not parsed = unknown wrapper.
/// - any other call from a listed pallet = left out.
/// - everything else = unknown wrapper.
///
/// Bare extrinsics are skipped; any other undecodable entry is an unknown wrapper.
pub fn read_block_for(
    spec: u32,
    tx: u32,
    consumer: &Account,
    lease: u64,
    raw: &[Vec<u8>],
) -> Result<Vec<crate::tenant_call::Extrinsic>, EnvelopeError> {
    check_runtime(spec, tx)?;
    if !((tx == 21 && (spec == 32 || spec == 33))
        || (tx == 22 && (spec == 34 || spec == 35))
        || (tx == 23 && spec == 36)
        || (tx == 24 && spec == 37)
        || (tx == 25 && spec == 38)
        || (tx == 26 && (39..=41).contains(&spec))
        || (tx == 27 && (spec == 42 || spec == 43))
        || (tx == 28 && spec == 44)
        || (tx == 29 && (45..=48).contains(&spec))
        || (tx == 30 && spec == 49)
        || (tx == 31 && spec == 50))
    {
        return Err(EnvelopeError::Unknown("no block reader for this row"));
    }
    let zero = Account([0u8; 32]);
    let unknown = |signer: Account| crate::tenant_call::Extrinsic {
        signer,
        wrapper: WRAPPER_UNKNOWN_CALL.into(),
        identity: zero.clone(),
        inner: None,
        outer: None,
    };
    let mut out = Vec::new();
    for ext in raw {
        if is_bare(ext) {
            continue;
        }
        let d = match decode_signed_extrinsic(ext) {
            Ok(d) => d,
            Err(_) => {
                out.push(crate::tenant_call::Extrinsic {
                    signer: zero.clone(),
                    wrapper: WRAPPER_UNDECODABLE.into(),
                    identity: zero.clone(),
                    inner: None,
                    outer: None,
                });
                continue;
            }
        };
        if d.call[0] == PALLET_LEASE && d.call[1] == CALL_REQUEST_COMPLETION {
            match lease_completion(&d.call) {
                Ok(Some(l)) if l == lease && &d.signer == consumer => {
                    out.push(crate::tenant_call::Extrinsic {
                        signer: d.signer,
                        wrapper: String::new(),
                        identity: zero.clone(),
                        inner: None,
                        outer: Some(crate::tenant_call::Call {
                            name: crate::tenant_call::COMPLETION_CALL.into(),
                            lease: l,
                        }),
                    });
                }
                Ok(Some(_)) => {}
                _ => out.push(unknown(d.signer)),
            }
            continue;
        }
        if never_carries_call(spec, d.call[0]) {
            continue;
        }
        out.push(unknown(d.signer));
    }
    Ok(out)
}

/// The signed schedule_workload calls in a block's raw extrinsics. A call whose
/// version cannot be read is still returned, with version 0, so it counts as a
/// match and the scope is not verified (never skipped). An extrinsic that does
/// not decode at all is not a schedule call and is skipped.
pub fn read_schedules(
    spec: u32,
    tx: u32,
    raw: &[Vec<u8>],
) -> Result<Vec<ScheduleCall>, EnvelopeError> {
    check_runtime(spec, tx)?;
    let mut out = Vec::new();
    for ext in raw {
        if is_bare(ext) {
            continue;
        }
        let Ok(d) = decode_signed_extrinsic(ext) else {
            continue;
        };
        let Ok(Some(hash)) = scheduled_resource_hash(&d.call) else {
            continue;
        };
        let version = schedule_version(spec, &d.call).unwrap_or(0);
        out.push(ScheduleCall {
            signer: d.signer,
            hash,
            version,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant_call::{find_completion, Result as TcResult};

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
        assert!(check_runtime(33, 21).is_ok());
        assert!(check_runtime(34, 22).is_ok());
        assert!(check_runtime(35, 22).is_ok());
        assert!(check_runtime(36, 23).is_ok());
        assert!(check_runtime(37, 24).is_ok());
        assert!(check_runtime(38, 25).is_ok());
        assert!(check_runtime(39, 26).is_ok());
        assert!(check_runtime(40, 26).is_ok());
        assert!(check_runtime(41, 26).is_ok());
        assert!(check_runtime(42, 27).is_ok());
        assert!(check_runtime(43, 27).is_ok());
        assert!(check_runtime(44, 28).is_ok());
        assert!(check_runtime(44, 27).is_err());
        assert!(check_runtime(45, 29).is_ok());
        assert!(check_runtime(46, 29).is_ok());
        assert!(check_runtime(47, 29).is_ok());
        assert!(check_runtime(48, 29).is_ok());
        assert!(check_runtime(49, 30).is_ok());
        assert!(check_runtime(49, 29).is_err());
        assert!(check_runtime(50, 31).is_ok());
        assert!(check_runtime(45, 28).is_err());
        assert!(check_runtime(43, 26).is_err());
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
        let block = read_block_for(
            32,
            21,
            &lease.consumer,
            lease_id,
            &block_extrinsics(COMPLETION_BLOCK),
        )
        .unwrap();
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
        let calls = read_schedules(32, 21, &block_extrinsics(SCHEDULE_BLOCK)).unwrap();
        assert_eq!(
            schedule_scope(&calls, &lease.resource_hash, &lease.consumer, None),
            Scope::TenantSigned
        );
    }

    #[test]
    fn the_committed_schedule_fixture_gives_version_2() {
        let b = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../agent-chain/testdata/runtime-fixtures/call_schedule_workload.bin"
        ))
        .unwrap();
        assert_eq!(schedule_version(38, &b).unwrap(), 2);
        // The same bytes without the GPU count are the layout before spec 38.
        let mut before = b.clone();
        before.remove(2 + 32 + 1 + 20);
        assert_eq!(schedule_version(37, &before).unwrap(), 2);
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

#[cfg(test)]
mod shared_cases {
    use super::*;
    use crate::tenant_call::{find_completion, Result as TcResult};

    const CASES: &str = include_str!("../../../../docs/adr/vectors/k9-reader-cases.txt");

    fn account(token: &str) -> Account {
        let b = match token {
            "C" => 0xC0,
            "B" => 0xB0,
            _ => 0x01,
        };
        Account([b; 32])
    }

    fn hash(token: &str) -> [u8; 32] {
        [if token == "H2" { 0x99 } else { 0x33 }; 32]
    }

    fn result(token: &str) -> TcResult {
        match token {
            "found" => TcResult::Found,
            "not_verified" => TcResult::NotVerified,
            _ => TcResult::NotFound,
        }
    }

    fn scope_name(scope: Scope) -> String {
        match scope {
            Scope::TenantSigned => "tenant".into(),
            Scope::Custodial => "custodial".into(),
            Scope::NotVerified => "not_verified".into(),
        }
    }

    /// Takes an optional leading "@spec/tx" off a case's input.
    fn runtime_of(input: &str, default: (u32, u32)) -> ((u32, u32), &str) {
        let Some((head, rest)) = input.strip_prefix('@').and_then(|i| i.split_once(' ')) else {
            return (default, input);
        };
        let (spec, tx) = head.split_once('/').unwrap();
        ((spec.parse().unwrap(), tx.parse().unwrap()), rest)
    }

    fn run(kind: &str, input: &str) -> String {
        let ((spec, tx), input) =
            runtime_of(input, if kind == "block" { (32, 21) } else { (36, 23) });
        let f: Vec<&str> = input.split_whitespace().collect();
        match kind {
            "envelope" => match decode_signed_extrinsic(&hex::decode(input).unwrap_or_default()) {
                Err(_) => "refused".into(),
                Ok(d) => format!(
                    "ok {} {} {} {}",
                    hex::encode(d.signer.0),
                    d.nonce,
                    d.tip,
                    hex::encode(&d.call)
                ),
            },
            "runtime" => {
                let spec: u32 = f[0].parse().unwrap();
                let tx: u32 = f[1].parse().unwrap();
                if check_runtime(spec, tx).is_ok() {
                    "ok".into()
                } else {
                    "refused".into()
                }
            }
            "lease" => match decode_lease(&hex::decode(input).unwrap_or_default()) {
                Err(_) => "refused".into(),
                Ok(l) => format!("ok {} {} {}", l.state, l.start, l.end),
            },
            "scope" => {
                let consumer = account(f[2]);
                let calls: Vec<ScheduleCall> = if f[0] == "-" {
                    Vec::new()
                } else {
                    f[0].split(';')
                        .map(|c| {
                            let p: Vec<&str> = c.split(':').collect();
                            ScheduleCall {
                                signer: account(p[0]),
                                hash: hash(p[1]),
                                version: p[2].parse().unwrap(),
                            }
                        })
                        .collect()
                };
                let bridge = if f[1] == "-" {
                    None
                } else {
                    Some(account(f[1]))
                };
                scope_name(schedule_scope(
                    &calls,
                    &hash("H1"),
                    &consumer,
                    bridge.as_ref(),
                ))
            }
            "schedules" => {
                let raw: Vec<Vec<u8>> = input.split(';').map(|i| hex::decode(i).unwrap()).collect();
                let calls = read_schedules(spec, tx, &raw).unwrap();
                scope_name(schedule_scope(&calls, &hash("H1"), &account("C"), None))
            }
            "terminal" => {
                let state: u8 = f[0].parse().unwrap();
                let lease = Lease {
                    provider: account("O"),
                    consumer: account("C"),
                    resource_hash: hash("H1"),
                    start: 0,
                    end: 0,
                    state,
                };
                let term: u32 = f[1].parse().unwrap();
                let anchor: u32 = f[2].parse().unwrap();
                if tenant_requested_holds(&lease, term, anchor, result(f[3])) {
                    "holds".into()
                } else {
                    "not".into()
                }
            }
            "block" => {
                let lease: u64 = f[0].parse().unwrap();
                let raw: Vec<Vec<u8>> = if f.len() > 1 && f[1] != "-" {
                    f[1].split(';').map(|i| hex::decode(i).unwrap()).collect()
                } else {
                    Vec::new()
                };
                let exts = read_block_for(spec, tx, &account("C"), lease, &raw).unwrap();
                match find_completion(&exts, &account("C"), lease) {
                    TcResult::Found => "found".into(),
                    TcResult::NotVerified => "not_verified".into(),
                    TcResult::NotFound => "not_found".into(),
                }
            }
            "answer" => {
                let state: u8 = f[0].parse().unwrap();
                let lease = Lease {
                    provider: account("O"),
                    consumer: account("C"),
                    resource_hash: hash("H1"),
                    start: 0,
                    end: 0,
                    state,
                };
                let term: u32 = f[1].parse().unwrap();
                let anchor: u32 = f[2].parse().unwrap();
                match tenant_requested_answer(&lease, term, anchor, result(f[3])) {
                    Answer::Holds => "holds".into(),
                    Answer::Failed => "failed".into(),
                    Answer::NotVerified => "not_verified".into(),
                }
            }
            other => panic!("unknown kind {other}"),
        }
    }

    /// Reads the same file as the Go side; the answers must match row for row.
    #[test]
    fn the_shared_k9_cases_give_the_same_answers_as_the_go_reader() {
        let mut n = 0;
        for line in CASES.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('|').map(str::trim).collect();
            assert_eq!(f.len(), 4, "bad row: {line}");
            let got = run(f[0], f[2]);
            assert_eq!(got, f[3], "{} {}", f[0], f[1]);
            n += 1;
        }
        assert_eq!(n, 89);
    }
}
