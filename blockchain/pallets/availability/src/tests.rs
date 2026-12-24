use crate as pallet_availability;
use crate::{EnsureActiveValidator, NetworkValidatorInspector};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types,
    traits::{ConstU32, ConstU64, EnsureOrigin},
};
use sp_runtime::{BuildStorage, DispatchError};

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(pub enum Test { System: frame_system, Availability: pallet_availability });

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
}

/// Account 7 only, mirroring how other tests in this crate pick an
/// arbitrary fixed id -- just enough to distinguish an active validator
/// from every other signed account in EnsureActiveValidator tests below.
pub struct OnlyAccountSeven;
impl NetworkValidatorInspector<u64> for OnlyAccountSeven {
    fn is_active(validator: &u64) -> bool {
        *validator == 7
    }
}

parameter_types! { pub const MaxLifetime: u64 = 10; }
impl crate::Config for Test {
    type ProofOrigin = frame_system::EnsureRoot<u64>;
    type ProviderInspector = ();
    type ValidatorInspector = OnlyAccountSeven;
    type MaxProofAge = MaxLifetime;
    // ADR-046 §2 (issue #230): the heartbeat duty-refund window. The
    // runtime wires 5; the mock keeps it small so the window's edges are
    // cheap to test.
    type HeartbeatRefundInterval = ConstU64<2>;
    type MaxProofSamples = ConstU32<100>;
    type WeightInfo = ();
}

fn new_test_ext() -> sp_io::TestExternalities {
    let storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    storage.into()
}

#[test]
fn heartbeat_records_block() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        assert_ok!(Availability::submit_heartbeat(RuntimeOrigin::signed(1)));
        assert_eq!(crate::LastHeartbeat::<Test>::get(1), Some(3));
    });
}

/// ADR-047 §3 (issue #231, slice 2/6): the surviving calls keep their
/// exact on-wire call indices -- `submit_heartbeat` at 0, `submit_proof`
/// at 3 -- and the indices the removed `issue_challenge`/`submit_response`
/// used (1 and 2) are a hole no call can ever claim again. FRAME gives
/// each call variant an explicit `#[codec(index = N)]`, so the gap is
/// legal and every surviving call's SCALE encoding is byte-identical to
/// before the removal; renumbering `submit_proof` down would have
/// silently re-encoded it. This test pins both halves: the surviving
/// indices, and the decode-time refusal of the removed ones.
#[test]
fn surviving_call_indices_are_pinned_and_removed_ones_are_a_hole() {
    use codec::{Decode, Encode};

    // submit_heartbeat: call index 0, no arguments.
    let heartbeat = crate::Call::<Test>::submit_heartbeat {};
    assert_eq!(heartbeat.encode(), vec![0u8]);

    // submit_proof: call index 3 -- NOT renumbered down after the
    // removal, so its wire encoding is unchanged.
    let proof = crate::Call::<Test>::submit_proof {
        provider: 1,
        sequence: 2,
        observed_at: 3,
        successful_samples: 4,
        total_samples: 5,
        payload_hash: [6; 32],
        signature: vec![7; 64],
    };
    assert_eq!(
        proof.encode()[0],
        3u8,
        "submit_proof must keep call index 3 (the ADR-047 §3 gap is not a renumbering)"
    );

    // The removed calls' indices no longer decode: a stale client (or a
    // signed transaction replayed from before the upgrade) carrying call
    // index 1 or 2 is refused at decode time, before any dispatch.
    for removed_index in [1u8, 2u8] {
        let bytes = [removed_index; 9];
        assert!(
            crate::Call::<Test>::decode(&mut &bytes[..]).is_err(),
            "call index {removed_index} died with issue_challenge/submit_response \
             (ADR-047 §3) and must not decode"
        );
    }
}

#[test]
fn proof_is_bounded_fresh_monotonic_and_idempotent() {
    new_test_ext().execute_with(|| {
        System::set_block_number(5);
        assert_ok!(Availability::submit_proof(
            RuntimeOrigin::root(),
            1,
            1,
            4,
            9,
            10,
            [3; 32],
            vec![7; 64]
        ));
        let summary = crate::LatestProof::<Test>::get(1).expect("summary");
        assert_eq!(summary.availability_bps, 9_000);
        assert_noop!(
            Availability::submit_proof(RuntimeOrigin::root(), 1, 1, 5, 1, 1, [4; 32], vec![7]),
            crate::Error::<Test>::ProofSequenceReplay
        );
        assert_noop!(
            Availability::submit_proof(RuntimeOrigin::root(), 1, 2, 5, 2, 1, [4; 32], vec![7]),
            crate::Error::<Test>::InvalidProofSamples
        );
        System::set_block_number(20);
        assert_noop!(
            Availability::submit_proof(RuntimeOrigin::root(), 1, 2, 1, 1, 1, [4; 32], vec![7]),
            crate::Error::<Test>::ProofTooOld
        );
    });
}

fn prove(sequence: u64, observed_at: u64) -> sp_runtime::DispatchResult {
    Availability::submit_proof(
        RuntimeOrigin::root(),
        1,
        sequence,
        observed_at,
        9,
        10,
        [3; 32],
        vec![7; 64],
    )
    .map(|_| ())
    .map_err(|e| e.error)
}

#[test]
fn a_proof_sequence_cannot_jump() {
    new_test_ext().execute_with(|| {
        System::set_block_number(5);
        assert_ok!(prove(1, 5));
        for sequence in [3, u64::MAX] {
            assert_noop!(prove(sequence, 5), crate::Error::<Test>::ProofSequenceGap);
        }
        assert_ok!(prove(2, 5));
    });
}

#[test]
fn an_older_observation_does_not_move_the_heartbeat_back() {
    new_test_ext().execute_with(|| {
        System::set_block_number(9);
        assert_ok!(Availability::submit_heartbeat(RuntimeOrigin::signed(1)));
        assert_ok!(prove(1, 4));
        assert_eq!(crate::LastHeartbeat::<Test>::get(1), Some(9));
        System::set_block_number(12);
        assert_ok!(prove(2, 11));
        assert_eq!(crate::LastHeartbeat::<Test>::get(1), Some(11));
    });
}

#[test]
fn proof_origin_and_signature_bounds_are_enforced() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_noop!(
            Availability::submit_proof(RuntimeOrigin::signed(2), 1, 1, 1, 1, 1, [1; 32], vec![1]),
            DispatchError::BadOrigin
        );
        assert_noop!(
            Availability::submit_proof(RuntimeOrigin::root(), 1, 1, 1, 1, 1, [1; 32], vec![]),
            crate::Error::<Test>::InvalidProofSignature
        );
        assert_noop!(
            Availability::submit_proof(RuntimeOrigin::root(), 1, 1, 1, 1, 1, [1; 32], vec![1; 97]),
            crate::Error::<Test>::ProofSignatureTooLong
        );
    });
}

#[test]
fn ensure_active_validator_accepts_only_a_signed_active_validator() {
    let result = EnsureActiveValidator::<Test>::ensure_origin(RuntimeOrigin::signed(7));
    assert_eq!(
        result.expect("account 7 is configured as the active validator"),
        7
    );
}

#[test]
fn ensure_active_validator_rejects_a_signed_inactive_account() {
    assert!(EnsureActiveValidator::<Test>::ensure_origin(RuntimeOrigin::signed(1)).is_err());
}

#[test]
fn ensure_active_validator_rejects_root_even_though_it_outranks_everything_else() {
    // Root is deliberately not a shortcut here: only a real, signed,
    // registered validator account may submit availability proofs.
    assert!(EnsureActiveValidator::<Test>::ensure_origin(RuntimeOrigin::root()).is_err());
}

#[test]
fn ensure_active_validator_rejects_none_origin() {
    assert!(EnsureActiveValidator::<Test>::ensure_origin(RuntimeOrigin::none()).is_err());
}

/// Pins `AvailabilitySummary`'s SCALE encoding, byte for byte.
///
/// The Control Plane decodes this struct straight off chain storage in
/// `control-plane/internal/blockchainbridge/availability.go`, by hand --
/// there is no shared schema between the two, so nothing but a test
/// stops the Rust side from reordering a field, widening a type, or
/// adding one, and leaving the Go decoder silently reading garbage that
/// still parses.
///
/// `TestDecodeAvailabilitySummaryMatchesThePalletEncoding` asserts the
/// same bytes decode to the same values on the Go side. Changing this
/// struct should break both; if you find yourself updating only one,
/// that is the bug this pair exists to catch.
///
/// Instantiated with `u32` rather than `BlockNumberFor<Test>` on purpose:
/// the encoding that matters is the one the *runtime* produces, and the
/// runtime's BlockNumber is u32 (the mock's is not necessarily).
#[test]
fn availability_summary_encoding_is_stable_for_the_control_plane_decoder() {
    use codec::Encode;

    let summary = crate::AvailabilitySummary::<u32> {
        sequence: 7,
        observed_at: 42,
        successful_samples: 95,
        total_samples: 100,
        availability_bps: 9_500,
        payload_hash: [0xAB; 32],
        signature: sp_runtime::BoundedVec::truncate_from(vec![0xCD; 64]),
    };

    let mut expected = Vec::new();
    expected.extend_from_slice(&7u64.to_le_bytes());
    expected.extend_from_slice(&42u32.to_le_bytes());
    expected.extend_from_slice(&95u32.to_le_bytes());
    expected.extend_from_slice(&100u32.to_le_bytes());
    expected.extend_from_slice(&9_500u16.to_le_bytes());
    expected.extend_from_slice(&[0xAB; 32]);
    // BoundedVec carries a SCALE compact length prefix: 64 << 2 | 0b01
    // == 0x0101, two-byte mode, little-endian. This is the one
    // variable-length part of the struct and the only place the Go
    // decoder has to parse rather than slice at a fixed offset.
    expected.extend_from_slice(&[0x01, 0x01]);
    expected.extend_from_slice(&[0xCD; 64]);

    assert_eq!(summary.encode(), expected);
    assert_eq!(summary.encode().len(), 120);
}

// --- ADR-046 §2 (issue #230): the duty refunds ---------------------------
//
// The availability duties -- submit_heartbeat and submit_proof -- are
// refunded (`Pays::No` in the post-dispatch info) exactly when the ADR's
// column names: an honest heartbeat inside the refund window, an accepted
// proof. Every refusal and every repeat keeps its fee (the default
// post-dispatch info), which is the ADR's "a duty that fails, or repeats
// one already recorded, keeps its fee". (The ADR's third availability row,
// `submit_response` -- "it answers an open challenge addressed to it" --
// died with ADR-047 §3's removal of the root-issued challenge path; the
// refund mechanisms around it live on.)

#[test]
fn heartbeat_refund_is_at_most_one_per_interval() {
    new_test_ext().execute_with(|| {
        use frame_support::dispatch::Pays;

        // The first heartbeat ever: refunded, and it anchors the window.
        System::set_block_number(3);
        let first = Availability::submit_heartbeat(RuntimeOrigin::signed(1)).expect("ok");
        assert_eq!(first.pays_fee, Pays::No, "the first heartbeat is free");
        assert_eq!(crate::LastRefundedHeartbeat::<Test>::get(1), Some(3));

        // Inside the window (the mock's interval is 2): pays, and does
        // NOT move the anchor -- paying can never extend a spammer's
        // free window.
        System::set_block_number(4);
        let second = Availability::submit_heartbeat(RuntimeOrigin::signed(1)).expect("ok");
        assert_eq!(second.pays_fee, Pays::Yes, "inside the window: pays");
        assert_eq!(
            crate::LastRefundedHeartbeat::<Test>::get(1),
            Some(3),
            "a paying heartbeat does not move the anchor"
        );

        // The window re-opens at anchor + interval: refunded again.
        System::set_block_number(5);
        let third = Availability::submit_heartbeat(RuntimeOrigin::signed(1)).expect("ok");
        assert_eq!(third.pays_fee, Pays::No, "the next window's beat is free");
        assert_eq!(crate::LastRefundedHeartbeat::<Test>::get(1), Some(5));

        // (The mock's ProviderInspector is the permissive `()` -- every
        // account is "registered" -- so this pallet's heartbeat has no
        // reachable refusal to pin here; the refusal path's no-refund
        // property is the error-return shape itself, which carries no
        // post-dispatch refund by construction.)
    });
}

#[test]
fn submit_proof_acceptance_is_a_refunded_duty() {
    new_test_ext().execute_with(|| {
        use frame_support::dispatch::Pays;

        System::set_block_number(5);
        // An accepted proof: refunded.
        let ok =
            Availability::submit_proof(RuntimeOrigin::root(), 1, 1, 4, 9, 10, [3; 32], vec![7; 64])
                .expect("ok");
        assert_eq!(ok.pays_fee, Pays::No, "an accepted proof is free");

        // The replayed sequence: refused, keeps its fee.
        assert_noop!(
            Availability::submit_proof(RuntimeOrigin::root(), 1, 1, 5, 1, 1, [4; 32], vec![7]),
            crate::Error::<Test>::ProofSequenceReplay
        );
    });
}
