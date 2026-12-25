//! The finalized head, kept for readers that run inside a runtime (SG58, ADR-068 Amendment 2).
//!
//! `block_on` inside a runtime task panics, so a reader that needs the finalized height from a task
//! cannot ask the chain there. This cache is filled by one background task that reads the head every
//! `refresh`. [`FinalizedHeadCache::get`] only reads the last value, and answers `None` once the height
//! has not risen for `max_age`: a stuck chain answers the same height forever, and a height that only
//! repeats is not fresh (SG65). The grant waits instead.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::verifier::{ChainVerifier, FinalizedHead};

/// How often the background task reads the finalized head.
pub const HEAD_REFRESH: Duration = Duration::from_secs(3);
/// The newest head older than this is not trusted.
pub const HEAD_MAX_AGE: Duration = Duration::from_secs(30);

pub struct FinalizedHeadCache {
    /// The highest head read, and when its height was first reached (SG65). Only a height above the
    /// highest seen renews it: a repeated or a lower height does not, so two nodes that answer in
    /// turn cannot keep the cache fresh (SG68).
    head: Arc<Mutex<Option<(FinalizedHead, Instant)>>>,
    max_age: Duration,
}

impl FinalizedHeadCache {
    /// Starts the background reader on `runtime`. The first read happens at once.
    pub fn start(
        verifier: Arc<dyn ChainVerifier>,
        runtime: &tokio::runtime::Handle,
        refresh: Duration,
        max_age: Duration,
    ) -> Self {
        let head: Arc<Mutex<Option<(FinalizedHead, Instant)>>> = Arc::new(Mutex::new(None));
        let cell = Arc::clone(&head);
        runtime.spawn(async move {
            loop {
                if let Ok(finalized) = verifier.finalized_head().await {
                    if let Ok(mut slot) = cell.lock() {
                        let renewed = match slot.as_ref() {
                            Some((known, _)) if finalized.number <= known.number => None,
                            _ => Some((finalized, Instant::now())),
                        };
                        if let Some(renewed) = renewed {
                            *slot = Some(renewed);
                        }
                    }
                }
                tokio::time::sleep(refresh).await;
            }
        });
        Self { head, max_age }
    }

    /// The last finalized head, or `None` when none was read or its height has not risen for
    /// `max_age`. Never waits on the chain, so it is safe to call from a task.
    pub fn get(&self) -> Option<FinalizedHead> {
        let slot = self.head.lock().ok()?;
        let (head, seen) = slot.as_ref()?;
        (seen.elapsed() <= self.max_age).then_some(*head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;

    fn wait_for(cache: &FinalizedHeadCache) -> Option<FinalizedHead> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(head) = cache.get() {
                return Some(head);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_task_reads_the_head_without_blocking_on_the_chain() {
        let chain = Arc::new(TestChain::new());
        let handle = tokio::runtime::Handle::current();
        let cache = FinalizedHeadCache::start(chain, &handle, HEAD_REFRESH, HEAD_MAX_AGE);
        // Called from inside a runtime task, as the granted writer calls it: must not panic.
        let read = tokio::spawn(async move { wait_for(&cache) })
            .await
            .expect("the task completes");
        let head = read.expect("the background reader filled the cache");
        assert_eq!(head.number, 100);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_head_older_than_max_age_is_not_trusted() {
        let chain = Arc::new(TestChain::new());
        let handle = tokio::runtime::Handle::current();
        // One read at the start, then the reader sleeps an hour: the value goes stale.
        let cache = FinalizedHeadCache::start(
            chain,
            &handle,
            Duration::from_secs(3600),
            Duration::from_millis(50),
        );
        assert!(wait_for(&cache).is_some(), "the first read lands");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(cache.get().is_none(), "a stale head answers None");
    }

    /// A chain whose height repeats is not fresh, however often it is read (SG65).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_repeated_height_is_not_fresh() {
        let chain = Arc::new(TestChain::new());
        let handle = tokio::runtime::Handle::current();
        // The reader asks every 5 ms and the height never moves: the reads all succeed.
        let cache = FinalizedHeadCache::start(
            chain,
            &handle,
            Duration::from_millis(5),
            Duration::from_millis(50),
        );
        assert!(wait_for(&cache).is_some(), "the first height is fresh");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            cache.get().is_none(),
            "a height that stayed the same for longer than max age is stale"
        );
    }

    /// Two nodes that answer a lower height in turn do not keep the cache fresh (SG68): only a
    /// height above the highest one seen renews it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_height_that_goes_down_again_is_not_fresh() {
        let chain = Arc::new(TestChain::new());
        chain
            .finalized_number
            .store(10, std::sync::atomic::Ordering::SeqCst);
        let handle = tokio::runtime::Handle::current();
        let cache = FinalizedHeadCache::start(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            &handle,
            Duration::from_millis(5),
            Duration::from_millis(50),
        );
        assert!(wait_for(&cache).is_some(), "the first height is fresh");
        // The reader sees 10, 9, 10, 9 in turn: none of them is above 10.
        let flip = tokio::spawn({
            let chain = Arc::clone(&chain);
            async move {
                for step in 0..40u32 {
                    let number = if step % 2 == 0 { 9 } else { 10 };
                    chain
                        .finalized_number
                        .store(number, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        });
        let _ = flip.await;
        assert!(
            cache.get().is_none(),
            "heights that only go down and up again are stale after max age"
        );
    }
}
