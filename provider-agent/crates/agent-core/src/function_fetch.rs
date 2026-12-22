//! The function side of the image fetch (ADR-077). It adapts
//! `layer_fetch::fetch_for_function_cancellable` to the `FunctionImageFetch` trait that
//! restart recovery calls. It has no downloader of its own: the sources, the scratch folder
//! and the live read are the caller's, so the deploy path and the functions share one fetch.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use crate::function_tie::{FunctionFetchError, FunctionImageFetch};
use crate::layer_fetch::{self, FunctionFetch, ImageLimits, LiveRead, SourceRef};
use crate::lease_layers::{LeaseKey, LeaseLayers};
use crate::TenantAccount;

/// Reads whether a lease is live on the finalized chain, right before an accept (IW6).
pub type LiveReader = Arc<dyn Fn(TenantAccount, u64) -> LiveRead + Send + Sync>;

/// The function fetch: one layer source list, one scratch folder, one set of limits, one
/// registry and one live reader, all supplied by the Agent's wiring.
pub struct LayerFunctionFetch {
    sources: Vec<SourceRef>,
    dest_dir: PathBuf,
    limits: ImageLimits,
    registry: Arc<RwLock<LeaseLayers>>,
    live: LiveReader,
}

impl LayerFunctionFetch {
    pub fn new(
        sources: Vec<SourceRef>,
        dest_dir: PathBuf,
        limits: ImageLimits,
        registry: Arc<RwLock<LeaseLayers>>,
        live: LiveReader,
    ) -> Self {
        Self {
            sources,
            dest_dir,
            limits,
            registry,
            live,
        }
    }
}

fn outcome(error: FunctionFetch) -> FunctionFetchError {
    match error {
        FunctionFetch::NotYet => {
            FunctionFetchError::NotYet("the image is not in the layer source yet".to_string())
        }
        FunctionFetch::LeaseEnded => FunctionFetchError::LeaseEnded,
        FunctionFetch::Refused(reason) => FunctionFetchError::Refused(reason),
    }
}

impl FunctionImageFetch for LayerFunctionFetch {
    fn fetch_for_function(
        &self,
        tenant: TenantAccount,
        lease: u64,
        manifest_digest: &str,
    ) -> Result<(), FunctionFetchError> {
        self.fetch_for_function_cancellable(tenant, lease, manifest_digest, &AtomicBool::new(false))
    }

    fn fetch_for_function_cancellable(
        &self,
        tenant: TenantAccount,
        lease: u64,
        manifest_digest: &str,
        cancel: &AtomicBool,
    ) -> Result<(), FunctionFetchError> {
        let live = self.live.clone();
        let read_live = move || live(tenant, lease);
        layer_fetch::fetch_for_function_cancellable(
            LeaseKey { tenant, lease },
            manifest_digest,
            &self.sources,
            &self.dest_dir,
            self.limits,
            &self.registry,
            &read_live,
            cancel,
        )
        .map_err(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A source that holds nothing: every digest is "not in the source".
    struct Empty;

    impl layer_fetch::LayerSource for Empty {
        fn open(&self, _digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            Ok(None)
        }
    }

    fn fetch_with(sources: Vec<SourceRef>, dir: &std::path::Path) -> LayerFunctionFetch {
        LayerFunctionFetch::new(
            sources,
            dir.to_path_buf(),
            ImageLimits::default(),
            Arc::new(RwLock::new(LeaseLayers::new())),
            Arc::new(|_, _| LiveRead::Live),
        )
    }

    fn tenant() -> TenantAccount {
        TenantAccount::from_committed_lease([9; 32])
    }

    #[test]
    fn an_image_the_source_lacks_is_not_yet_and_the_function_waits() {
        let dir = tempfile::tempdir().expect("dir");
        let fetch = fetch_with(vec![Arc::new(Empty)], dir.path());
        let digest = format!("sha256:{}", "6".repeat(64));
        let result = fetch.fetch_for_function(tenant(), 42, &digest);
        assert!(
            matches!(result, Err(FunctionFetchError::NotYet(_))),
            "{result:?}"
        );
    }

    #[test]
    fn a_digest_that_is_not_pinned_is_refused_for_good() {
        let dir = tempfile::tempdir().expect("dir");
        let fetch = fetch_with(vec![Arc::new(Empty)], dir.path());
        let result = fetch.fetch_for_function(tenant(), 42, "sha256:not-hex");
        assert!(
            matches!(result, Err(FunctionFetchError::Refused(_))),
            "{result:?}"
        );
    }

    #[test]
    fn a_cancelled_fetch_still_answers_with_one_of_the_three_outcomes() {
        let dir = tempfile::tempdir().expect("dir");
        let fetch = fetch_with(vec![Arc::new(Empty)], dir.path());
        let digest = format!("sha256:{}", "7".repeat(64));
        let result =
            fetch.fetch_for_function_cancellable(tenant(), 43, &digest, &AtomicBool::new(true));
        assert!(result.is_err(), "{result:?}");
    }
}
