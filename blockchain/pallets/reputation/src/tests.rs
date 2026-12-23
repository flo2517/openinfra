use crate as pallet_reputation;
use crate::pallet::VectorDimension;
use crate::{EnsureActiveValidator, NetworkValidatorInspector};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, traits::EnsureOrigin};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(pub enum Test { System: frame_system, Reputation: pallet_reputation });

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
}

/// Account 7 only -- just enough to distinguish an active validator from
/// every other signed account in EnsureActiveValidator tests below.
pub struct OnlyAccountSeven;
impl NetworkValidatorInspector<u64> for OnlyAccountSeven {
    fn is_active(validator: &u64) -> bool {
        *validator == 7
    }
}

parameter_types! {
    pub const DefaultScore: u32 = 500;
    pub const MaxScore: u32 = 1_000;
}
impl crate::Config for Test {
    type ProviderInspector = ();
    type ValidatorInspector = OnlyAccountSeven;
    type DefaultScore = DefaultScore;
    type MaxScore = MaxScore;
}

fn new_test_ext() -> sp_io::TestExternalities {
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap()
        .into()
}

#[test]
fn a_dimension_score_updates_the_vector_and_the_global_score() {
    new_test_ext().execute_with(|| {
        assert_ok!(Reputation::set_dimension_score(
            &2,
            VectorDimension::Availability,
            9_000
        ));
        let vector = Reputation::vector(2).expect("vector");
        assert_eq!(vector.availability, 900);
        assert_eq!(vector.global, 580);
        assert_eq!(crate::ReputationScores::<Test>::get(2), Some(900));
    });
}

#[test]
fn an_out_of_range_dimension_score_is_refused() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Reputation::set_dimension_score(&2, VectorDimension::Compute, 10_001),
            crate::Error::<Test>::AvailabilityOutOfBounds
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
    assert!(EnsureActiveValidator::<Test>::ensure_origin(RuntimeOrigin::root()).is_err());
}

#[test]
fn ensure_active_validator_rejects_none_origin() {
    assert!(EnsureActiveValidator::<Test>::ensure_origin(RuntimeOrigin::none()).is_err());
}
