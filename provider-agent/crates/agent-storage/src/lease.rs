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
}

/// A lease as a write grant is checked against it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// The lease's provider and recorded end block, if the chain has it.
    pub lease: Option<([u8; 32], u64)>,
    /// The key that acts for that provider at this height: its own account
    /// until it has rotated (ADR-049 Amendment 6).
    pub provider_key: Option<[u8; 32]>,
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

/// A lease: the genesis of its chain, and its number.
type Id = ([u8; 32], u64);

/// The last answer for a lease: until when it holds, and whose it was, unless
/// the read failed.
type Answer = (Instant, Result<Option<[u8; 32]>, LeaseError>);

/// The same, for what a write grant reads.
type View = (Instant, Result<Option<Seen>, LeaseError>);

#[derive(Default)]
pub(crate) struct Gate {
    source: Option<Arc<dyn Leases>>,
    answers: Mutex<HashMap<Id, Answer>>,
    views: Mutex<HashMap<Id, View>>,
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
    pub(crate) fn new(source: Arc<dyn Leases>) -> Self {
        Self {
            source: Some(source),
            answers: Mutex::default(),
            views: Mutex::default(),
        }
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
                return *view;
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
        views.insert(lease, (until, view));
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
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_provider_of_a_running_lease_passes_and_an_end_is_seen() {
        let chain = Arc::new(Chain::default());
        let gate = Gate::new(chain.clone());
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
        let gate = Gate::new(chain.clone());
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
