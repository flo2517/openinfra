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

    /// For each of `accounts`, in order, the key that signs for it, all read at
    /// one finalized head (ADR-068 Amendment 5).
    async fn signers(&self, accounts: &[[u8; 32]]) -> Result<Vec<Signer>, String>;
}

/// How long after a change of key a grant signed by the replaced key is still
/// taken (ADR-068 Amendment 5), in finalized blocks. Each replaced key counts
/// from its own change.
pub const REPLACED_KEY_BLOCKS: u64 = 28_800;
/// The most replaced keys of an account a node looks at.
pub const MAX_REPLACED_KEYS: usize = 4;

/// What the chain says signs for an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The key in force for the account: its own until it has rotated.
    pub key: [u8; 32],
    /// The account's own key was itself replaced and signs nothing: the listed
    /// key was never an account that rotated, but a key of one.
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

/// Each key that acts for a listed account, and that account. A key in force
/// that was rotated to wins over the same key listed by itself, so that a
/// customer keeps the names and the quota of the listed account.
fn acting_keys(listed: &[[u8; 32]], signers: &[Signer]) -> HashMap<[u8; 32], [u8; 32]> {
    let pairs = || listed.iter().zip(signers);
    let own = pairs()
        .filter(|(account, signer)| signer.key == **account && signer.in_force(account, account))
        .map(|(account, _)| (*account, *account));
    let rotated = pairs()
        .filter(|(account, signer)| signer.key != **account)
        .map(|(account, signer)| (signer.key, *account));
    own.chain(rotated).collect()
}

/// A lease: the genesis of its chain, and its number.
type Id = ([u8; 32], u64);

/// The last answer for a lease: until when it holds, and whose it was, unless
/// the read failed.
type Answer = (Instant, Result<Option<[u8; 32]>, LeaseError>);

/// The same, for what a write grant reads.
type View = (Instant, Result<Option<Seen>, LeaseError>);

/// Which listed account each key acts for, and until when that holds.
struct Acting {
    until: Instant,
    accounts: Result<HashMap<[u8; 32], [u8; 32]>, LeaseError>,
}

#[derive(Default)]
pub(crate) struct Gate {
    source: Option<Arc<dyn Leases>>,
    answers: Mutex<HashMap<Id, Answer>>,
    views: Mutex<HashMap<Id, View>>,
    /// The keys the operator lists, each the name of an account.
    listed: Vec<[u8; 32]>,
    acting: Mutex<Option<Acting>>,
    /// One read of the listed accounts' keys at a time.
    reading: tokio::sync::Mutex<()>,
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
            listed,
            ..Self::default()
        }
    }

    /// Whether this node reads the chain.
    pub(crate) fn reads_chain(&self) -> bool {
        self.source.is_some()
    }

    /// The listed account that `key` acts for now (ADR-068 Amendment 5): the
    /// account whose key in force it is. A replaced key acts for none.
    pub(crate) async fn account_of(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, LeaseError> {
        if let Some(account) = self.known(key) {
            return account;
        }
        self.read_accounts().await?;
        self.known(key).unwrap_or(Err(LeaseError::Unreadable))
    }

    /// What the last read says of `key`, while it holds.
    fn known(&self, key: &[u8; 32]) -> Option<Result<Option<[u8; 32]>, LeaseError>> {
        let acting = self.acting();
        let acting = acting.as_ref()?;
        (Instant::now() < acting.until).then(|| match &acting.accounts {
            Ok(accounts) => Ok(accounts.get(key).copied()),
            Err(error) => Err(*error),
        })
    }

    /// Reads the listed accounts' keys, unless the last read still holds.
    async fn read_accounts(&self) -> Result<(), LeaseError> {
        let Some(source) = &self.source else {
            return Err(LeaseError::NoChain);
        };
        let _alone = self.reading.lock().await;
        let holds = self
            .acting()
            .as_ref()
            .is_some_and(|acting| Instant::now() < acting.until);
        if holds {
            return Ok(());
        }
        let asked = Instant::now();
        let accounts = tokio::time::timeout(READ, source.signers(&self.listed))
            .await
            .unwrap_or_else(|_| Err("the read took too long".to_string()))
            .and_then(|signers| {
                if signers.len() == self.listed.len() {
                    Ok(acting_keys(&self.listed, &signers))
                } else {
                    Err("the chain source answered for another number of accounts".to_string())
                }
            })
            .map_err(|reason| {
                tracing::warn!(%reason, "the keys of the listed accounts cannot be read");
                LeaseError::Unreadable
            });
        let until = match accounts {
            Ok(_) => asked + FRESH,
            Err(_) => Instant::now() + FAILED,
        };
        let failed = accounts.as_ref().err().copied();
        *self.acting() = Some(Acting { until, accounts });
        failed.map_or(Ok(()), Err)
    }

    fn acting(&self) -> MutexGuard<'_, Option<Acting>> {
        self.acting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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

        async fn signers(&self, _accounts: &[[u8; 32]]) -> Result<Vec<Signer>, String> {
            Err("not asked here".to_string())
        }
    }

    #[test]
    fn a_key_acts_for_the_account_that_has_it_in_force() {
        let signer = |key: u8, retired| Signer {
            key: [key; 32],
            retired,
            replaced: Vec::new(),
        };
        // Account 1 has not rotated; account 2 is now key 9; the listed key 3 is
        // a key that was itself replaced; account 4 is now key 5, which the
        // operator also listed.
        let listed = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
        let signers = [
            signer(1, false),
            signer(9, false),
            signer(3, true),
            signer(5, false),
            signer(5, false),
        ];
        let acting = acting_keys(&listed, &signers);
        assert_eq!(acting.get(&[1; 32]), Some(&[1; 32]));
        assert_eq!(acting.get(&[9; 32]), Some(&[2; 32]));
        assert_eq!(acting.get(&[5; 32]), Some(&[4; 32]));
        for replaced in [[2; 32], [3; 32], [4; 32]] {
            assert_eq!(acting.get(&replaced), None);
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
