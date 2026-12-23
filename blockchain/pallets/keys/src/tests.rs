use crate::{
    self as pallet_keys, CheckRetiredKey, CurrentKey, Error, IdentityOfKey, IdentityRules,
    KeyHistory, KeySignature, RetiredKeys, Rotations, PRESENT_KEY_CALL, RETIRED_KEY,
    ROTATED_IDENTITY,
};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types, traits::Contains, weights::Weight,
};
use sp_core::{ed25519, sr25519, Pair};
use sp_runtime::{
    traits::{IdentityLookup, TransactionExtension, TxBaseImplication},
    transaction_validity::{InvalidTransaction, TransactionSource, TransactionValidityError},
    AccountId32, BuildStorage, DispatchResult,
};
use std::cell::RefCell;

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        Keys: pallet_keys,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = AccountId32;
    type Lookup = IdentityLookup<AccountId32>;
    type AccountData = pallet_balances::AccountData<u64>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type AccountStore = System;
}

const FUNDS: u64 = 1_000;
const FEE: u64 = 10;
const FLOAT: u64 = 100;

thread_local! {
    static SWAPPED: RefCell<Vec<(AccountId32, AccountId32, bool)>> = const { RefCell::new(Vec::new()) };
}

pub struct Rules;
impl IdentityRules for Rules {
    fn may_rotate(identity: &AccountId32) -> bool {
        *identity != seed(9)
    }
    fn is_fresh(new_key: &AccountId32) -> bool {
        System::account_nonce(new_key) == 0
    }
    fn rotate_statement_key(
        _: &AccountId32,
        outgoing: &AccountId32,
        new_key: &AccountId32,
        is_ed25519: bool,
    ) -> DispatchResult {
        SWAPPED.with(|swapped| {
            swapped
                .borrow_mut()
                .push((outgoing.clone(), new_key.clone(), is_ed25519))
        });
        Ok(())
    }
}

/// Everything but a remark with an event, which stands for a refused call.
pub struct ActAs;
impl Contains<RuntimeCall> for ActAs {
    fn contains(call: &RuntimeCall) -> bool {
        !matches!(
            call,
            RuntimeCall::System(frame_system::Call::remark_with_event { .. })
        )
    }
}

pub struct PresentKey;
impl Contains<RuntimeCall> for PresentKey {
    fn contains(call: &RuntimeCall) -> bool {
        matches!(
            call,
            RuntimeCall::Keys(pallet_keys::Call::act_as { .. })
                | RuntimeCall::Balances(pallet_balances::Call::transfer_keep_alive { .. })
        )
    }
}

parameter_types! {
    pub const RotationFee: u64 = FEE;
    pub const RotationFloat: u64 = FLOAT;
    pub const MaxDeadline: u64 = 100;
}

impl pallet_keys::Config for Test {
    type RuntimeCall = RuntimeCall;
    type Currency = Balances;
    type Rules = Rules;
    type ActAsCalls = ActAs;
    type PresentKeyCalls = PresentKey;
    type RotationFee = RotationFee;
    type RotationFloat = RotationFloat;
    type MaxDeadline = MaxDeadline;
    type WeightInfo = ();
}

fn pair(n: u8) -> ed25519::Pair {
    ed25519::Pair::from_seed(&[n; 32])
}

fn seed(n: u8) -> AccountId32 {
    AccountId32::new(pair(n).public().0)
}

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(seed(1), FUNDS), (seed(8), FUNDS), (seed(9), FUNDS)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext = sp_io::TestExternalities::new(storage);
    ext.execute_with(|| {
        System::set_block_number(5);
        SWAPPED.with(|swapped| swapped.borrow_mut().clear());
    });
    ext
}

fn sign(n: u8, message: &[u8]) -> KeySignature {
    KeySignature::Ed25519(pair(n).sign(message).0)
}

fn signed(who: AccountId32) -> RuntimeOrigin {
    RuntimeOrigin::signed(who)
}

/// Identity 1 moves to key `new`, carried by account 8.
fn rotate(new: u8, present: u8) -> DispatchResult {
    let message = Keys::rotation_message(&seed(1), &seed(new), 50);
    Keys::rotate_by_signature(
        signed(seed(8)),
        seed(1),
        seed(new),
        50,
        sign(present, &message),
        sign(new, &message),
    )
}

fn act_as(key: u8, call: RuntimeCall) -> frame_support::dispatch::DispatchResultWithPostInfo {
    Keys::act_as(signed(seed(key)), seed(1), Box::new(call))
}

fn transfer(to: u8, value: u64) -> RuntimeCall {
    RuntimeCall::Balances(pallet_balances::Call::transfer_keep_alive {
        dest: seed(to),
        value,
    })
}

#[test]
fn a_first_rotation_moves_the_key_and_leaves_the_identity_where_it_is() {
    new_test_ext().execute_with(|| {
        assert_ok!(rotate(2, 1));

        assert_eq!(CurrentKey::<Test>::get(seed(1)), Some(seed(2)));
        assert_eq!(IdentityOfKey::<Test>::get(seed(2)), Some(seed(1)));
        assert!(!RetiredKeys::<Test>::contains_key(seed(1)));
        assert_eq!(Rotations::<Test>::get(seed(1)), 1);
        let past = KeyHistory::<Test>::get(seed(1), 0).unwrap();
        assert_eq!((past.key, past.from, past.to), (seed(1), 0, 5));
        assert_eq!(Balances::free_balance(seed(1)), FUNDS - FEE - FLOAT);
        assert_eq!(Balances::free_balance(seed(2)), FLOAT);
        SWAPPED.with(|swapped| assert_eq!(*swapped.borrow(), vec![(seed(1), seed(2), true)]));
    });
}

#[test]
fn a_second_rotation_retires_the_outgoing_key_and_takes_back_its_balance() {
    new_test_ext().execute_with(|| {
        assert_ok!(rotate(2, 1));
        System::set_block_number(7);
        let message = Keys::rotation_message(&seed(1), &seed(3), 50);
        let call = RuntimeCall::Keys(pallet_keys::Call::rotate {
            new_key: seed(3),
            deadline: 50,
            new_key_signature: sign(3, &message),
        });
        assert_ok!(act_as(2, call));

        assert_eq!(CurrentKey::<Test>::get(seed(1)), Some(seed(3)));
        assert_eq!(RetiredKeys::<Test>::get(seed(2)), Some(7));
        assert_eq!(IdentityOfKey::<Test>::get(seed(2)), None);
        assert_eq!(Balances::free_balance(seed(2)), 0);
        assert_eq!(Balances::free_balance(seed(1)), FUNDS - 2 * FEE - FLOAT);
        let past = KeyHistory::<Test>::get(seed(1), 1).unwrap();
        assert_eq!((past.key, past.from, past.to), (seed(2), 5, 7));
        assert_noop!(act_as(2, transfer(8, 1)), Error::<Test>::NotPresentKey);
    });
}

#[test]
fn the_signatures_bind_the_keys_the_counter_and_the_deadline() {
    new_test_ext().execute_with(|| {
        let message = Keys::rotation_message(&seed(1), &seed(2), 50);
        let call = |key_signature, new_signature, deadline| {
            Keys::rotate_by_signature(
                signed(seed(8)),
                seed(1),
                seed(2),
                deadline,
                key_signature,
                new_signature,
            )
        };
        assert_noop!(
            call(sign(1, &message), sign(3, &message), 50),
            Error::<Test>::BadNewKeySignature
        );
        assert_noop!(
            call(sign(3, &message), sign(2, &message), 50),
            Error::<Test>::BadKeySignature
        );
        assert_noop!(
            call(sign(1, &message), sign(2, &message), 51),
            Error::<Test>::BadNewKeySignature
        );
        assert_noop!(
            call(sign(1, &message), sign(2, &message), 4),
            Error::<Test>::DeadlinePassed
        );
        assert_noop!(
            call(sign(1, &message), sign(2, &message), 106),
            Error::<Test>::DeadlineTooFar
        );
        assert_ok!(call(sign(1, &message), sign(2, &message), 50));
        // The same signatures again: the present key and the counter moved.
        assert_noop!(
            call(sign(1, &message), sign(2, &message), 50),
            Error::<Test>::KeyNotFresh
        );
        // The identity's own account no longer authorizes anything.
        let next = Keys::rotation_message(&seed(1), &seed(3), 50);
        assert_noop!(rotate(3, 1), Error::<Test>::BadKeySignature);
        assert_ok!(Keys::rotate_by_signature(
            signed(seed(8)),
            seed(1),
            seed(3),
            50,
            sign(2, &next),
            sign(3, &next),
        ));
    });
}

#[test]
fn an_sr25519_key_can_rotate_in() {
    new_test_ext().execute_with(|| {
        let new = sr25519::Pair::from_seed(&[4; 32]);
        let new_key = AccountId32::new(new.public().0);
        let message = Keys::rotation_message(&seed(1), &new_key, 50);
        assert_ok!(Keys::rotate(
            signed(seed(1)),
            new_key.clone(),
            50,
            KeySignature::Sr25519(new.sign(&message).0),
        ));
        SWAPPED.with(|swapped| assert_eq!(*swapped.borrow(), vec![(seed(1), new_key, false)]));
    });
}

#[test]
fn a_new_key_must_be_fresh_and_an_identity_must_be_one() {
    new_test_ext().execute_with(|| {
        System::inc_account_nonce(seed(4));
        assert_noop!(rotate(4, 1), Error::<Test>::KeyNotFresh);
        assert_noop!(rotate(1, 1), Error::<Test>::KeyNotFresh);
        assert_ok!(rotate(2, 1));
        assert_ok!(rotate(3, 2));
        // Retired, then present.
        assert_noop!(rotate(2, 3), Error::<Test>::KeyNotFresh);
        assert_noop!(rotate(3, 3), Error::<Test>::KeyNotFresh);

        let message = Keys::rotation_message(&seed(3), &seed(5), 50);
        assert_noop!(
            Keys::rotate(signed(seed(3)), seed(5), 50, sign(5, &message)),
            Error::<Test>::NotAnIdentity
        );
        let message = Keys::rotation_message(&seed(2), &seed(5), 50);
        assert_noop!(
            Keys::rotate(signed(seed(2)), seed(5), 50, sign(5, &message)),
            Error::<Test>::NotAnIdentity
        );
        let message = Keys::rotation_message(&seed(9), &seed(5), 50);
        assert_noop!(
            Keys::rotate(signed(seed(9)), seed(5), 50, sign(5, &message)),
            Error::<Test>::NotRotatable
        );
    });
}

#[test]
fn the_zero_account_is_neither_an_identity_nor_a_key() {
    new_test_ext().execute_with(|| {
        let zero = AccountId32::new([0; 32]);
        assert_noop!(
            Keys::rotate_by_signature(
                signed(seed(8)),
                zero.clone(),
                seed(2),
                50,
                KeySignature::Ed25519([0; 64]),
                sign(2, &Keys::rotation_message(&zero, &seed(2), 50)),
            ),
            Error::<Test>::NotRotatable
        );
        assert_noop!(
            Keys::rotate(signed(seed(1)), zero, 50, KeySignature::Ed25519([0; 64])),
            Error::<Test>::KeyNotFresh
        );
    });
}

#[test]
fn act_as_dispatches_as_the_identity_and_fails_when_its_call_fails() {
    new_test_ext().execute_with(|| {
        assert_ok!(rotate(2, 1));

        assert_ok!(act_as(2, transfer(8, 25)));
        assert_eq!(Balances::free_balance(seed(8)), FUNDS + 25);
        System::assert_last_event(
            pallet_keys::Event::ActedAs {
                identity: seed(1),
                key: seed(2),
            }
            .into(),
        );

        System::reset_events();
        let error = act_as(2, transfer(8, 10 * FUNDS)).unwrap_err().error;
        assert_eq!(error, sp_runtime::ArithmeticError::Underflow.into());
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Keys(pallet_keys::Event::ActedAs { .. })
        )));

        assert_noop!(act_as(3, transfer(8, 1)), Error::<Test>::NotPresentKey);
        assert_noop!(act_as(1, transfer(8, 1)), Error::<Test>::NotPresentKey);
        let nested = RuntimeCall::Keys(pallet_keys::Call::act_as {
            identity: seed(1),
            call: Box::new(transfer(8, 1)),
        });
        assert_noop!(act_as(2, nested), Error::<Test>::CallNotAllowed);
        let filtered =
            RuntimeCall::System(frame_system::Call::remark_with_event { remark: vec![1] });
        assert_noop!(act_as(2, filtered), Error::<Test>::CallNotAllowed);
    });
}

#[test]
fn a_rotation_needs_the_fee_but_never_fails_for_the_float() {
    new_test_ext().execute_with(|| {
        assert_ok!(Balances::force_set_balance(
            RuntimeOrigin::root(),
            seed(1),
            FEE
        ));
        // The account must outlive the burn.
        assert!(rotate(2, 1).is_err());

        assert_ok!(Balances::force_set_balance(
            RuntimeOrigin::root(),
            seed(1),
            FEE + 3
        ));
        assert_ok!(rotate(2, 1));
        assert_eq!(Balances::free_balance(seed(2)), 2);
        assert_eq!(Balances::free_balance(seed(1)), 1);
    });
}

fn check(who: u8, call: &RuntimeCall) -> Result<(), TransactionValidityError> {
    CheckRetiredKey::<Test>::new()
        .validate(
            signed(seed(who)),
            call,
            &frame_support::dispatch::DispatchInfo {
                call_weight: Weight::zero(),
                ..Default::default()
            },
            0,
            (),
            &TxBaseImplication(()),
            TransactionSource::External,
        )
        .map(|_| ())
}

fn refused(code: u8) -> Result<(), TransactionValidityError> {
    Err(InvalidTransaction::Custom(code).into())
}

#[test]
fn the_extension_holds_the_three_rules() {
    new_test_ext().execute_with(|| {
        let act = RuntimeCall::Keys(pallet_keys::Call::act_as {
            identity: seed(1),
            call: Box::new(transfer(8, 1)),
        });
        let remark = RuntimeCall::System(frame_system::Call::remark { remark: vec![] });
        assert_eq!(check(1, &remark), Ok(()));

        assert_ok!(rotate(2, 1));
        assert_eq!(check(1, &remark), refused(ROTATED_IDENTITY));
        assert_eq!(check(1, &act), refused(ROTATED_IDENTITY));
        assert_eq!(check(2, &act), Ok(()));
        assert_eq!(check(2, &transfer(8, 1)), Ok(()));
        assert_eq!(check(2, &remark), refused(PRESENT_KEY_CALL));

        assert_ok!(rotate(3, 2));
        assert_eq!(check(2, &act), refused(RETIRED_KEY));
        assert_eq!(check(2, &transfer(8, 1)), refused(RETIRED_KEY));
        assert_eq!(check(3, &act), Ok(()));
        assert_eq!(check(1, &remark), refused(ROTATED_IDENTITY));
    });
}
