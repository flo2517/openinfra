//! A read grant holds only while its lease runs (ADR-068 Amendment 1). The node
//! asks the finalized chain through [`Leases`], and refuses when it cannot tell.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

/// How long an answer of the chain is reused: two blocks.
const FRESH: Duration = Duration::from_secs(6);
/// How long a failed read is answered without asking again.
const FAILED: Duration = Duration::from_secs(1);
/// The longest one read of the chain may take.
const READ: Duration = Duration::from_secs(10);
/// Answers kept before the stale ones are dropped.
const KEPT: usize = 512;

/// The chain, as far as the node needs it.
#[tonic::async_trait]
pub trait Leases: Send + Sync {
    /// The key that acts for the provider of lease `id` of the chain `genesis`
    /// while the lease runs: it is Created or Active on the finalized chain and
    /// its end block has not come. The key is the provider's account, or the
    /// one it has rotated to (ADR-049 Amendment 6). `None` if this is another
    /// chain, there is no such lease or it is over. An error is why it cannot
    /// be told.
    async fn running_provider(
        &self,
        genesis: &[u8; 32],
        id: u64,
    ) -> Result<Option<[u8; 32]>, String>;

    /// What the finalized chain `genesis` holds of lease `id`, over or not,
    /// and at what height, for a write grant. `None` if this is another chain.
    async fn observed_lease(&self, genesis: &[u8; 32], id: u64) -> Result<Option<Seen>, String>;

    /// The finalized height, as told to a tenant that lists its names.
    async fn finalized_height(&self) -> Result<u64, String>;

    /// The account that `key` was rotated in for and is in force for, if it is
    /// one (`Keys::IdentityOfKey`), on the finalized chain.
    async fn identity_of(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, String>;

    /// Whether `key` still signs for itself on the finalized chain: it has not
    /// rotated, and is not a key that was replaced.
    async fn signs_for_itself(&self, key: &[u8; 32]) -> Result<bool, String>;
}

/// How long after a change of key a grant signed by the replaced key is still
/// taken (ADR-068 Amendment 5), in finalized blocks. Each replaced key counts
/// from its own change.
pub const REPLACED_KEY_BLOCKS: u64 = 28_800;
/// The most replaced keys of an account a node looks at.
pub const MAX_REPLACED_KEYS: usize = 4;

/// What the chain says signs for the consumer of a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The key in force for the account: its own until it has rotated.
    pub key: [u8; 32],
    /// The account's own key was itself replaced and signs nothing: the account
    /// is a key that signed for another one.
    pub retired: bool,
    /// The keys the account rotated away from within [`REPLACED_KEY_BLOCKS`],
    /// the latest first, at most [`MAX_REPLACED_KEYS`].
    pub replaced: Vec<Replaced>,
}

/// A key that was replaced, and the block at which it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Replaced {
    pub key: [u8; 32],
    pub at: u64,
}

impl Signer {
    /// Whether `key` is the key in force for `account`.
    fn in_force(&self, account: &[u8; 32], key: &[u8; 32]) -> bool {
        self.key == *key && !(self.retired && key == account)
    }

    /// Whether a grant that `key` signed is still taken at `finalized`,
    /// although `key` was replaced.
    pub(crate) fn still_takes(&self, key: &[u8; 32], finalized: u64) -> bool {
        self.replaced.iter().any(|replaced| {
            replaced.key == *key && finalized < replaced.at.saturating_add(REPLACED_KEY_BLOCKS)
        })
    }

    /// Whether a grant that `key` signed is taken at `finalized` for a lease
    /// whose consumer is `account`.
    pub(crate) fn takes(&self, account: &[u8; 32], key: &[u8; 32], finalized: u64) -> bool {
        self.in_force(account, key) || self.still_takes(key, finalized)
    }
}

/// A lease as a write grant is checked against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The lease's provider and recorded end block, if the chain has it.
    pub lease: Option<([u8; 32], u64)>,
    /// The key that acts for that provider at this height: its own account
    /// until it has rotated (ADR-049 Amendment 6).
    pub provider_key: Option<[u8; 32]>,
    /// The lease's consumer and what signs for it, read at the same height,
    /// if the chain has the lease.
    pub consumer: Option<([u8; 32], Signer)>,
    /// The finalized height of this view.
    pub finalized: u64,
}

/// Why a grant's lease does not let its reader read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseError {
    NoChain,
    Unreadable,
    NotRunning,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What the last read says of `key`, while it holds.
fn held(answers: &KeyAnswers, key: &[u8; 32]) -> Option<Result<Option<[u8; 32]>, LeaseError>> {
    let answers = lock(answers);
    let (until, answer) = answers.get(key)?;
    (Instant::now() < *until).then_some(*answer)
}

/// A lease: the genesis of its chain, and its number.
type Id = ([u8; 32], u64);

/// The last answer for a lease: until when it holds, and whose it was, unless
/// the read failed.
type Answer = (Instant, Result<Option<[u8; 32]>, LeaseError>);

/// The same, for what a write grant reads.
type View = (Instant, Result<Option<Seen>, LeaseError>);

/// The last answer for a key: until when it holds, and which listed account the
/// key acts for, unless the read failed.
type KeyAnswer = (Instant, Result<Option<[u8; 32]>, LeaseError>);

type KeyAnswers = Mutex<HashMap<[u8; 32], KeyAnswer>>;

#[derive(Default)]
pub(crate) struct Gate {
    source: Option<Arc<dyn Leases>>,
    answers: Mutex<HashMap<Id, Answer>>,
    views: Mutex<HashMap<Id, View>>,
    /// The keys the operator lists, each the name of an account, and the lock
    /// that keeps to one read of each at a time.
    listed: HashMap<[u8; 32], Arc<tokio::sync::Mutex<()>>>,
    /// The one read at a time of all the keys that are not listed, so that many
    /// of them neither fill the chain source nor delay the listed ones.
    unlisted: tokio::sync::Mutex<()>,
    listed_answers: KeyAnswers,
    unlisted_answers: KeyAnswers,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Gate")
            .field("chain", &self.source.is_some())
            .finish_non_exhaustive()
    }
}

impl Gate {
    pub(crate) fn new(source: Arc<dyn Leases>, listed: Vec<[u8; 32]>) -> Self {
        Self {
            source: Some(source),
            listed: listed
                .into_iter()
                .map(|key| (key, Arc::default()))
                .collect(),
            ..Self::default()
        }
    }

    /// Whether this node reads the chain.
    pub(crate) fn reads_chain(&self) -> bool {
        self.source.is_some()
    }

    /// The listed account that `key` acts for now (ADR-068 Amendment 5): the one
    /// it was rotated in for, or itself if it is listed and has neither rotated
    /// nor been replaced. A replaced key acts for none. Each key is looked up by
    /// itself, so that a read that fails refuses that key only.
    pub(crate) async fn account_of(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, LeaseError> {
        let Some(source) = &self.source else {
            return Err(LeaseError::NoChain);
        };
        let (alone, answers) = match self.listed.get(key) {
            Some(alone) => (alone.as_ref(), &self.listed_answers),
            None => (&self.unlisted, &self.unlisted_answers),
        };
        if let Some(answer) = held(answers, key) {
            return answer;
        }
        // The wait is bounded too; running out of it says nothing of the key.
        let _alone = tokio::time::timeout(READ, alone.lock())
            .await
            .map_err(|_| LeaseError::Unreadable)?;
        if let Some(answer) = held(answers, key) {
            return answer;
        }
        let asked = Instant::now();
        let answer = tokio::time::timeout(READ, self.read_key(source.as_ref(), key))
            .await
            .unwrap_or_else(|_| Err("the read took too long".to_string()))
            .map_err(|reason| {
                tracing::warn!(%reason, "the account of a storage key cannot be read");
                LeaseError::Unreadable
            });
        let until = match answer {
            Ok(_) => asked + FRESH,
            Err(_) => Instant::now() + FAILED,
        };
        let mut answers = lock(answers);
        if answers.len() >= KEPT {
            let now = Instant::now();
            answers.retain(|_, (until, _)| now < *until);
            if answers.len() >= KEPT {
                answers.clear();
            }
        }
        answers.insert(*key, (until, answer));
        answer
    }

    /// At most three reads: the account the key was rotated in for, and, for a
    /// listed key, whether it has rotated or was replaced.
    async fn read_key(
        &self,
        source: &dyn Leases,
        key: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, String> {
        if let Some(account) = source.identity_of(key).await? {
            if self.listed.contains_key(&account) {
                return Ok(Some(account));
            }
        }
        let own = self.listed.contains_key(key) && source.signs_for_itself(key).await?;
        Ok(own.then_some(*key))
    }

    /// Lets through only the provider of a lease that runs.
    pub(crate) async fn check(
        &self,
        genesis: &[u8; 32],
        id: u64,
        reader: &[u8; 32],
    ) -> Result<(), LeaseError> {
        let provider = self.provider((*genesis, id)).await?;
        if provider.as_ref() == Some(reader) {
            Ok(())
        } else {
            Err(LeaseError::NotRunning)
        }
    }

    async fn provider(&self, lease: Id) -> Result<Option<[u8; 32]>, LeaseError> {
        let Some(source) = &self.source else {
            return Err(LeaseError::NoChain);
        };
        if let Some((until, answer)) = self.answers().get(&lease) {
            if Instant::now() < *until {
                return *answer;
            }
        }
        // Aged from before the read, which may be slow.
        let asked = Instant::now();
        let answer = tokio::time::timeout(READ, source.running_provider(&lease.0, lease.1))
            .await
            .unwrap_or_else(|_| Err("the read took too long".to_string()))
            .map_err(|reason| {
                tracing::warn!(lease = lease.1, %reason, "the lease of a read grant cannot be read");
                LeaseError::Unreadable
            });
        let until = match answer {
            Ok(_) => asked + FRESH,
            // From now: a read may have taken longer than this.
            Err(_) => Instant::now() + FAILED,
        };
        let mut answers = self.answers();
        if answers.len() >= KEPT {
            let now = Instant::now();
            answers.retain(|_, (until, _)| now < *until);
            if answers.len() >= KEPT {
                answers.clear();
            }
        }
        answers.insert(lease, (until, answer));
        answer
    }

    /// The lease a write grant names, as the chain shows it now or a moment
    /// ago. `None` if the grant is of another chain.
    pub(crate) async fn observe(
        &self,
        genesis: &[u8; 32],
        id: u64,
    ) -> Result<Option<Seen>, LeaseError> {
        let Some(source) = &self.source else {
            return Err(LeaseError::NoChain);
        };
        let lease = (*genesis, id);
        if let Some((until, view)) = self.views().get(&lease) {
            if Instant::now() < *until {
                return view.clone();
            }
        }
        let asked = Instant::now();
        let view = tokio::time::timeout(READ, source.observed_lease(genesis, id))
            .await
            .unwrap_or_else(|_| Err("the read took too long".to_string()))
            .map_err(|reason| {
                tracing::warn!(lease = id, %reason, "the lease of a write grant cannot be read");
                LeaseError::Unreadable
            });
        let until = match view {
            Ok(_) => asked + FRESH,
            Err(_) => Instant::now() + FAILED,
        };
        let mut views = self.views();
        if views.len() >= KEPT {
            let now = Instant::now();
            views.retain(|_, (until, _)| now < *until);
            if views.len() >= KEPT {
                views.clear();
            }
        }
        views.insert(lease, (until, view.clone()));
        view
    }

    /// The finalized height, or 0 when this node cannot tell.
    pub(crate) async fn finalized_height(&self) -> u64 {
        let Some(source) = &self.source else {
            return 0;
        };
        tokio::time::timeout(READ, source.finalized_height())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0)
    }

    fn views(&self) -> MutexGuard<'_, HashMap<Id, View>> {
        self.views
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn answers(&self) -> MutexGuard<'_, HashMap<Id, Answer>> {
        self.answers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// What the chain says now, and how often it was asked.
    #[derive(Default)]
    struct Chain {
        answer: Mutex<Option<Result<Option<[u8; 32]>, String>>>,
        reads: AtomicUsize,
    }

    impl Chain {
        fn says(&self, answer: Option<Result<Option<[u8; 32]>, String>>) {
            *self.answer.lock().unwrap() = answer;
        }
    }

    #[tonic::async_trait]
    impl Leases for Chain {
        async fn running_provider(
            &self,
            _genesis: &[u8; 32],
            _id: u64,
        ) -> Result<Option<[u8; 32]>, String> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let answer = self.answer.lock().unwrap().clone();
            match answer {
                Some(answer) => answer,
                // A source that never answers.
                None => std::future::pending().await,
            }
        }

        async fn observed_lease(
            &self,
            _genesis: &[u8; 32],
            _id: u64,
        ) -> Result<Option<Seen>, String> {
            Err("not asked here".to_string())
        }

        async fn finalized_height(&self) -> Result<u64, String> {
            Err("not asked here".to_string())
        }

        async fn identity_of(&self, _key: &[u8; 32]) -> Result<Option<[u8; 32]>, String> {
            Err("not asked here".to_string())
        }

        async fn signs_for_itself(&self, _key: &[u8; 32]) -> Result<bool, String> {
            Err("not asked here".to_string())
        }
    }

    /// The keys of a chain: who each was rotated in for, those that sign for
    /// themselves no more, and those whose read fails or never ends.
    #[derive(Default)]
    struct Keys {
        rotated_in: HashMap<[u8; 32], [u8; 32]>,
        gone: Vec<[u8; 32]>,
        failing: Vec<[u8; 32]>,
        hanging: Vec<[u8; 32]>,
        reads: AtomicUsize,
    }

    #[tonic::async_trait]
    impl Leases for Keys {
        async fn running_provider(
            &self,
            _genesis: &[u8; 32],
            _id: u64,
        ) -> Result<Option<[u8; 32]>, String> {
            Err("not asked here".to_string())
        }

        async fn observed_lease(
            &self,
            _genesis: &[u8; 32],
            _id: u64,
        ) -> Result<Option<Seen>, String> {
            Err("not asked here".to_string())
        }

        async fn finalized_height(&self) -> Result<u64, String> {
            Err("not asked here".to_string())
        }

        async fn identity_of(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, String> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if self.hanging.contains(key) {
                std::future::pending::<()>().await;
            }
            if self.failing.contains(key) {
                return Err("no such value".to_string());
            }
            Ok(self.rotated_in.get(key).copied())
        }

        async fn signs_for_itself(&self, key: &[u8; 32]) -> Result<bool, String> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            Ok(!self.gone.contains(key))
        }
    }

    fn keys_gate(keys: Keys, listed: &[u8]) -> (Arc<Keys>, Arc<Gate>) {
        let keys = Arc::new(keys);
        let listed = listed.iter().map(|key| [*key; 32]).collect();
        (keys.clone(), Arc::new(Gate::new(keys, listed)))
    }

    #[tokio::test]
    async fn a_key_acts_for_the_account_that_has_it_in_force() {
        // Account 1 has not rotated; account 2 is now key 9; the listed key 3 is
        // a key that was itself replaced; account 4 is now key 5, which the
        // operator also listed. Key 6 is in force for an account nobody listed,
        // and is listed itself; key 7 is in force for another such account.
        let keys = Keys {
            rotated_in: HashMap::from([
                ([9; 32], [2; 32]),
                ([5; 32], [4; 32]),
                ([6; 32], [60; 32]),
                ([7; 32], [70; 32]),
            ]),
            gone: vec![[2; 32], [3; 32], [4; 32]],
            ..Keys::default()
        };
        let (_, gate) = keys_gate(keys, &[1, 2, 3, 4, 5, 6]);
        for (key, account) in [
            (1, Some(1)),
            (9, Some(2)),
            (2, None),
            (3, None),
            (5, Some(4)),
            (4, None),
            (6, Some(6)),
            (7, None),
            (8, None),
        ] {
            assert_eq!(
                gate.account_of(&[key; 32]).await,
                Ok(account.map(|a| [a; 32])),
                "key {key}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_key_that_cannot_be_read_leaves_the_others_served() {
        let keys = Keys {
            failing: vec![[1; 32]],
            ..Keys::default()
        };
        let (keys, gate) = keys_gate(keys, &[1, 2]);
        assert_eq!(gate.account_of(&[1; 32]).await, Err(LeaseError::Unreadable));
        assert_eq!(gate.account_of(&[2; 32]).await, Ok(Some([2; 32])));
        // A failure is answered again for a second, an answer for six.
        let asked = keys.reads.load(Ordering::Relaxed);
        assert_eq!(gate.account_of(&[1; 32]).await, Err(LeaseError::Unreadable));
        assert_eq!(gate.account_of(&[2; 32]).await, Ok(Some([2; 32])));
        assert_eq!(keys.reads.load(Ordering::Relaxed), asked);
        tokio::time::advance(FAILED).await;
        assert_eq!(gate.account_of(&[1; 32]).await, Err(LeaseError::Unreadable));
        assert_eq!(keys.reads.load(Ordering::Relaxed), asked + 1);
        tokio::time::advance(FRESH).await;
        assert_eq!(gate.account_of(&[2; 32]).await, Ok(Some([2; 32])));
        assert_eq!(keys.reads.load(Ordering::Relaxed), asked + 3);
    }

    #[tokio::test(start_paused = true)]
    async fn unlisted_keys_that_wait_do_not_delay_a_listed_one() {
        let keys = Keys {
            hanging: vec![[8; 32], [9; 32]],
            ..Keys::default()
        };
        let (keys, gate) = keys_gate(keys, &[1]);
        let waiting: Vec<_> = [8u8, 9]
            .into_iter()
            .map(|key| {
                let gate = gate.clone();
                tokio::spawn(async move { gate.account_of(&[key; 32]).await })
            })
            .collect();
        tokio::task::yield_now().await;
        let before = Instant::now();
        assert_eq!(gate.account_of(&[1; 32]).await, Ok(Some([1; 32])));
        assert_eq!(Instant::now(), before);
        // One unlisted key is read at a time.
        assert_eq!(keys.reads.load(Ordering::Relaxed), 1 + 2);
        for call in waiting {
            assert_eq!(call.await.unwrap(), Err(LeaseError::Unreadable));
        }
    }

    #[test]
    fn a_replaced_key_is_taken_for_its_own_28_800_blocks() {
        let replaced = |key: u8, at| Replaced { key: [key; 32], at };
        // Rotated twice: from 1 to 2 at block 1,000, to 3 at block 20,000.
        let signer = Signer {
            key: [3; 32],
            retired: false,
            replaced: vec![replaced(2, 20_000), replaced(1, 1_000)],
        };
        let account = [1; 32];
        assert!(signer.takes(&account, &[3; 32], 1_000_000));
        // The second change neither cut nor lengthened the first key's time.
        assert!(signer.takes(&account, &[1; 32], 1_000 + REPLACED_KEY_BLOCKS - 1));
        assert!(!signer.takes(&account, &[1; 32], 1_000 + REPLACED_KEY_BLOCKS));
        assert!(signer.takes(&account, &[2; 32], 20_000 + REPLACED_KEY_BLOCKS - 1));
        assert!(!signer.takes(&account, &[2; 32], 20_000 + REPLACED_KEY_BLOCKS));
        assert!(!signer.takes(&account, &[4; 32], 0));
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_provider_of_a_running_lease_passes_and_an_end_is_seen() {
        let chain = Arc::new(Chain::default());
        let gate = Gate::new(chain.clone(), Vec::new());
        chain.says(Some(Ok(Some([1; 32]))));
        assert_eq!(gate.check(&[9; 32], 7, &[1; 32]).await, Ok(()));
        assert_eq!(
            gate.check(&[9; 32], 7, &[2; 32]).await,
            Err(LeaseError::NotRunning)
        );
        // Reused for a short time, then asked again.
        chain.says(Some(Ok(None)));
        assert_eq!(gate.check(&[9; 32], 7, &[1; 32]).await, Ok(()));
        assert_eq!(chain.reads.load(Ordering::Relaxed), 1);
        tokio::time::advance(FRESH).await;
        assert_eq!(
            gate.check(&[9; 32], 7, &[1; 32]).await,
            Err(LeaseError::NotRunning)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_chain_that_cannot_be_read_refuses() {
        let none = Gate::default();
        assert_eq!(
            none.check(&[9; 32], 7, &[1; 32]).await,
            Err(LeaseError::NoChain)
        );

        let chain = Arc::new(Chain::default());
        let gate = Gate::new(chain.clone(), Vec::new());
        chain.says(Some(Ok(Some([1; 32]))));
        assert_eq!(gate.check(&[9; 32], 7, &[1; 32]).await, Ok(()));
        tokio::time::advance(FRESH).await;
        // A stale answer is not reused when the chain fails or stays silent.
        chain.says(Some(Err("not synced".into())));
        assert_eq!(
            gate.check(&[9; 32], 7, &[1; 32]).await,
            Err(LeaseError::Unreadable)
        );
        // The failure is answered for a short time without another read.
        chain.says(Some(Ok(Some([1; 32]))));
        assert_eq!(
            gate.check(&[9; 32], 7, &[1; 32]).await,
            Err(LeaseError::Unreadable)
        );
        assert_eq!(chain.reads.load(Ordering::Relaxed), 2);
        tokio::time::advance(FAILED).await;
        chain.says(None);
        assert_eq!(
            gate.check(&[9; 32], 7, &[1; 32]).await,
            Err(LeaseError::Unreadable)
        );
    }
}
