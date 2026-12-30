//! When the controller makes a pass (ADR-065 §6): at every new finalized head,
//! and after `period` with no pass whatever the heads do.

use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Interval, MissedTickBehavior};

use crate::controller::{MeshChain, READ_LIMIT};

/// How often the finalized head is looked at. It is a third of a block.
pub const HEAD_POLL: Duration = Duration::from_secs(1);

pub struct Cadence {
    ticks: Interval,
    heads: watch::Receiver<u64>,
    watcher: JoinHandle<()>,
}

impl Cadence {
    /// Watches `chain`'s head in a task of its own, so that a head finalized
    /// during a pass starts the next one as soon as that pass ends.
    pub fn start<C: MeshChain + 'static>(chain: C, period: Duration) -> Self {
        let (tell, heads) = watch::channel(0);
        let watcher = tokio::spawn(async move {
            loop {
                if let Ok(Ok(head)) = tokio::time::timeout(READ_LIMIT, chain.head()).await {
                    tell.send_if_modified(|seen| {
                        std::mem::replace(seen, head.number) != head.number
                    });
                }
                tokio::time::sleep(HEAD_POLL).await;
            }
        });
        let mut ticks = tokio::time::interval(period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            ticks,
            heads,
            watcher,
        }
    }

    /// Waits for the next pass.
    pub async fn next(&mut self) {
        tokio::select! {
            _ = self.ticks.tick() => {}
            // Never an error: the watcher holds the other end while this lives.
            _ = self.heads.changed() => self.ticks.reset(),
        }
        // This pass sees what has been finalized until now.
        self.heads.borrow_and_update();
    }
}

impl Drop for Cadence {
    fn drop(&mut self) {
        self.watcher.abort();
    }
}
