//! The image of the Agent's isolation probe (ADR-079), fetched before the offer is published. The
//! probe runs before every start, so without its image this Agent can start nothing: an offer would
//! only attract leases that fail.

use std::future::Future;
use std::time::Duration;

use agent_executor::{BollardEngine, ExecutorError};
use tokio::sync::watch;
use tracing::{info, warn};

const FIRST_RETRY: Duration = Duration::from_secs(10);
const LONGEST_RETRY: Duration = Duration::from_secs(600);

/// Pulls the image when it is not on the host yet. No network is needed when it is.
pub(crate) async fn ensure(image: &str) -> Result<(), ExecutorError> {
    BollardEngine::connect()?
        .with_probe_image(image.to_string())
        .ensure_probe_image()
        .await
}

/// Turns true once the image is on the host, and stays true.
pub(crate) fn spawn_until_present(image: String) -> watch::Receiver<bool> {
    retry_until_ok(move || {
        let image = image.clone();
        async move { ensure(&image).await }
    })
}

fn retry_until_ok<Attempt, Outcome>(attempt: Attempt) -> watch::Receiver<bool>
where
    Attempt: Fn() -> Outcome + Send + 'static,
    Outcome: Future<Output = Result<(), ExecutorError>> + Send,
{
    let (done, present) = watch::channel(false);
    tokio::spawn(async move {
        let mut wait = FIRST_RETRY;
        while let Err(error) = attempt().await {
            warn!(
                %error,
                retry_in = ?wait,
                "this Agent cannot start a new workload yet, so it publishes no new offer; an offer \
                 that already stands and running workloads are left as they are"
            );
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(LONGEST_RETRY);
        }
        info!("the isolation probe image is on this host");
        let _ = done.send(true);
    });
    present
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn a_refused_pull_is_tried_again_with_a_growing_wait_until_it_works() {
        let tries: Arc<Mutex<Vec<Instant>>> = Arc::default();
        let seen = Arc::clone(&tries);
        let mut present = retry_until_ok(move || {
            let seen = Arc::clone(&seen);
            async move {
                let mut seen = seen.lock().unwrap();
                seen.push(Instant::now());
                if seen.len() < 10 {
                    return Err(ExecutorError::Engine("toomanyrequests".to_string()));
                }
                Ok(())
            }
        });
        assert!(!*present.borrow());
        present.wait_for(|present| *present).await.expect("present");
        let waits: Vec<u64> = tries
            .lock()
            .unwrap()
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).as_secs())
            .collect();
        assert_eq!(waits, [10, 20, 40, 80, 160, 320, 600, 600, 600]);
    }
}
