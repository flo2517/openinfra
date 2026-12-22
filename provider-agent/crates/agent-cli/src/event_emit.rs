//! Sends the Agent's provider-signed event log entries to the Control Plane
//! (ADR-039 §3, Amendment 1, issue #339).
//!
//! The entries are built and signed by `agent_api::providerevents`. This
//! module only supplies the transport: it reuses the same mTLS failover
//! connection the heartbeat path uses, and calls `SubmitProviderEvent`.

use crate::{
    connect_control_plane_with_failover, connect_control_plane_with_identity,
    control_plane_client_identity,
};
use agent_api::openinfra::{controlplane::v1 as controlplanev1, shared::v1 as sharedv1};
use agent_api::providerevents::{EventSubmitter, ProviderHeadSource};
use agent_core::{local_state::LocalState, AgentConfig};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::sync::Arc;

/// Submits envelopes over the Control Plane connection, as this Agent's
/// configured provider. Built only after the Agent has joined.
pub struct ControlPlaneSubmitter {
    pub config: AgentConfig,
    pub dev: bool,
    /// The issued leaf certificate lives here, the same source the heartbeat
    /// path uses for its mTLS identity.
    pub state: Arc<LocalState>,
}

#[async_trait]
impl EventSubmitter for ControlPlaneSubmitter {
    async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()> {
        let provider_id = self
            .config
            .agent
            .id
            .clone()
            .context("provider is not joined; no provider id to submit under")?;
        let dev = self.dev;
        let identity_override = control_plane_client_identity(&self.state)?;
        let (channel, _index) = connect_control_plane_with_failover(&self.config, |url| {
            let identity_override = identity_override.clone();
            async move { connect_control_plane_with_identity(&url, dev, identity_override).await }
        })
        .await?;
        let mut client =
            controlplanev1::control_plane_service_client::ControlPlaneServiceClient::new(channel);
        let event_id = submit_envelope(&mut client, &provider_id, envelope).await?;
        tracing::debug!(event_id = %event_id, "provider event accepted");
        Ok(())
    }
}

/// Reads this Agent's stored head from the Control Plane
/// (`GetProviderSubjectHead`, read-only). Uses the same connection as submit.
pub struct ControlPlaneHeadSource {
    pub config: AgentConfig,
    pub dev: bool,
    pub state: Arc<LocalState>,
}

#[async_trait]
impl ProviderHeadSource for ControlPlaneHeadSource {
    async fn stored_head(&self, subject_id: &[u8]) -> Result<Option<sharedv1::EventEnvelope>> {
        let provider_id = self
            .config
            .agent
            .id
            .clone()
            .context("provider is not joined; no provider id to read under")?;
        let dev = self.dev;
        let identity_override = control_plane_client_identity(&self.state)?;
        let (channel, _index) = connect_control_plane_with_failover(&self.config, |url| {
            let identity_override = identity_override.clone();
            async move { connect_control_plane_with_identity(&url, dev, identity_override).await }
        })
        .await?;
        let mut client =
            controlplanev1::control_plane_service_client::ControlPlaneServiceClient::new(channel);
        let response = client
            .get_provider_subject_head(controlplanev1::GetProviderSubjectHeadRequest {
                provider_id,
                subject_type: agent_api::providerevents::PROVIDER_ATTESTED.to_string(),
                subject_id: subject_id.to_vec(),
            })
            .await
            .context("GetProviderSubjectHead")?
            .into_inner();
        if !response.found {
            return Ok(None);
        }
        response
            .envelope
            .map(Some)
            .context("GetProviderSubjectHead found an entry but returned no envelope")
    }
}

/// Calls SubmitProviderEvent and returns the stored event_id.
pub async fn submit_envelope(
    client: &mut controlplanev1::control_plane_service_client::ControlPlaneServiceClient<
        tonic::transport::Channel,
    >,
    provider_id: &str,
    envelope: sharedv1::EventEnvelope,
) -> Result<String> {
    let response = client
        .submit_provider_event(controlplanev1::SubmitProviderEventRequest {
            provider_id: provider_id.to_string(),
            envelope: Some(envelope),
        })
        .await
        .context("SubmitProviderEvent")?;
    Ok(response.into_inner().event_id)
}
