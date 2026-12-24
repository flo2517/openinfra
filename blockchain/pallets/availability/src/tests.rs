use crate as pallet_availability;
use frame_support::{assert_ok, derive_impl, traits::ConstU64};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(pub enum Test { System: frame_system, Availability: pallet_availability });

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
}

impl crate::Config for Test {
    type ProviderInspector = ();
    // ADR-046 §2 (issue #230): the heartbeat duty-refund window. The
    // runtime wires 5; the mock keeps it small so the window's edges are
    // cheap to test.
    type HeartbeatRefundInterval = ConstU64<2>;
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

/// ADR-047 §3 and Amendment 6: `submit_heartbeat` is call 0, and the indices of
/// the removed calls (1 to 3) decode to nothing.
#[test]
fn the_heartbeat_is_the_only_call() {
    use codec::{Decode, Encode};

    assert_eq!(crate::Call::<Test>::submit_heartbeat {}.encode(), vec![0u8]);
    for removed in 1..=3u8 {
        let bytes = [[removed].as_slice(), &[1; 200]].concat();
        assert!(crate::Call::<Test>::decode(&mut &bytes[..]).is_err());
    }
}

// --- ADR-046 §2 (issue #230): the duty refunds ---------------------------
//
// An honest heartbeat inside the refund window is refunded (`Pays::No` in the
// post-dispatch info). Every refusal and every repeat keeps its fee.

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
