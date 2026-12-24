//! ADR-077: the one constructor the Agent uses for the function fetch. It takes the layer
//! sources, the scratch folder, the limits, the registry and the liveness answer, and returns
//! main's `layer_fetch::LayerFunctionFetch`. The liveness answer is a plain closure, so tests
//! pass a fake in place of the finalized-lease read. Nothing here reads the chain.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::layer_fetch::{ImageLimits, LayerFunctionFetch, SourceRef};
use crate::layer_liveness::LeaseLiveness;
use crate::lease_layers::LeaseLayers;

pub fn function_fetch(
    sources: Vec<SourceRef>,
    dest_dir: PathBuf,
    limits: ImageLimits,
    registry: Arc<RwLock<LeaseLayers>>,
    live: LeaseLiveness,
) -> LayerFunctionFetch {
    LayerFunctionFetch {
        sources: crate::layer_fetch::fixed_sources(sources),
        dest_dir,
        limits,
        registry,
        live,
    }
}

/// The same adapter over a per-deployment source factory: each fetch asks the factory for its
/// own sources, so one lease's sources never serve another (ADR-077 storage source).
pub fn function_fetch_with_factory(
    sources: Arc<dyn crate::layer_fetch::LayerSourceFactory>,
    dest_dir: PathBuf,
    limits: ImageLimits,
    registry: Arc<RwLock<LeaseLayers>>,
    live: LeaseLiveness,
) -> LayerFunctionFetch {
    LayerFunctionFetch {
        sources,
        dest_dir,
        limits,
        registry,
        live,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function_tie::{FunctionFetchError, FunctionImageFetch};
    use crate::layer_dir_source::DirLayerSource;
    use crate::layer_fetch::LiveRead;
    use crate::TenantAccount;

    fn tenant() -> TenantAccount {
        TenantAccount::from_committed_lease([9; 32])
    }

    fn fetch(dir: &std::path::Path, live: LeaseLiveness) -> LayerFunctionFetch {
        let source: SourceRef = Arc::new(DirLayerSource::new(dir).expect("source folder"));
        function_fetch(
            vec![source],
            dir.join("work"),
            ImageLimits::default(),
            Arc::new(RwLock::new(LeaseLayers::new())),
            live,
        )
    }

    #[test]
    fn an_image_the_directory_lacks_is_not_yet_whatever_the_liveness_says() {
        let dir = tempfile::tempdir().expect("dir");
        let digest = format!("sha256:{}", "a".repeat(64));
        // IL19: an ended lease is read first, so it answers LeaseEnded; the others are not yet.
        for (answer, expected_not_yet) in [
            (LiveRead::Live, true),
            (LiveRead::Ended, false),
            (LiveRead::Unknown, true),
        ] {
            let live: LeaseLiveness = Arc::new(move |_, _| answer);
            let result = fetch(dir.path(), live).fetch_for_function(tenant(), 42, &digest);
            if expected_not_yet {
                assert!(
                    matches!(result, Err(FunctionFetchError::NotYet(_))),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(FunctionFetchError::LeaseEnded)),
                    "{result:?}"
                );
            }
        }
    }

    #[test]
    fn an_unpinned_digest_is_refused_for_good() {
        let dir = tempfile::tempdir().expect("dir");
        let live: LeaseLiveness = Arc::new(|_, _| LiveRead::Live);
        let result = fetch(dir.path(), live).fetch_for_function(tenant(), 42, "sha256:zz");
        assert!(
            matches!(result, Err(FunctionFetchError::Refused(_))),
            "{result:?}"
        );
    }
}
