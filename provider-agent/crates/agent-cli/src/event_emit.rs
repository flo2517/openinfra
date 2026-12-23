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
use std::time::Duration;

/// How long one call waits for the Control Plane's answer. Without it, a
/// Control Plane that keeps the connection open and never answers would hold
/// the single event worker, and with it every workload's entries.
const EVENT_CALL_DEADLINE: Duration = Duration::from_secs(15);

fn with_deadline<T>(message: T, deadline: Duration) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request.set_timeout(deadline);
    request
}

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
        let event_id =
            submit_envelope(&mut client, &provider_id, envelope, EVENT_CALL_DEADLINE).await?;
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
        let response = match client
            .get_provider_subject_head(with_deadline(
                controlplanev1::GetProviderSubjectHeadRequest {
                    provider_id,
                    subject_type: agent_api::providerevents::PROVIDER_ATTESTED.to_string(),
                    subject_id: subject_id.to_vec(),
                },
                EVENT_CALL_DEADLINE,
            ))
            .await
        {
            Ok(response) => response.into_inner(),
            // EA10: a status other than a transport failure parks this subject.
            Err(status) => match refusal_for(status.code(), status.message()) {
                Some(refusal) => return Err(refusal),
                None => return Err(anyhow::Error::new(status).context("GetProviderSubjectHead")),
            },
        };
        if !response.found {
            return Ok(None);
        }
        // EA10b: a head answer without its envelope parks the subject.
        match response.envelope {
            Some(envelope) => Ok(Some(envelope)),
            None => Err(anyhow::Error::new(
                agent_api::providerevents::HealableRefusal(
                    "GetProviderSubjectHead found an entry but returned no envelope".to_string(),
                ),
            )),
        }
    }
}

/// Calls SubmitProviderEvent and returns the stored event_id.
pub async fn submit_envelope(
    client: &mut controlplanev1::control_plane_service_client::ControlPlaneServiceClient<
        tonic::transport::Channel,
    >,
    provider_id: &str,
    envelope: sharedv1::EventEnvelope,
    deadline: Duration,
) -> Result<String> {
    let response = client
        .submit_provider_event(with_deadline(
            controlplanev1::SubmitProviderEventRequest {
                provider_id: provider_id.to_string(),
                envelope: Some(envelope),
            },
            deadline,
        ))
        .await;
    match response {
        Ok(response) => Ok(response.into_inner().event_id),
        // EA7. A taken sequence or an invalid entry cannot become valid by
        // waiting: the Agent stops that subject for good. FailedPrecondition
        // (lease not finalized, not yet owned, provider not active),
        // Unauthenticated and Internal may clear: the subject parks and is
        // retried slowly. An older Control Plane still answers
        // FailedPrecondition for permanent errors, and then the subject parks.
        Err(status) => match refusal_for(status.code(), status.message()) {
            Some(refusal) => Err(refusal),
            None => Err(anyhow::Error::new(status).context("SubmitProviderEvent")),
        },
    }
}

/// EA10 and EA7. Which failures a status is, for the Agent's worker.
/// `None` is a transport failure (no answer came): retried in place, with the
/// same bytes. A permanent refusal stops the subject for good. Every other
/// status parks the subject, so one answer cannot hold all the others.
/// `Cancelled` is what tonic reports when this side's own deadline passes.
pub fn refusal_for(code: tonic::Code, message: &str) -> Option<anyhow::Error> {
    use agent_api::providerevents::{HealableRefusal, PermanentRefusal};
    match code {
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled => None,
        tonic::Code::AlreadyExists | tonic::Code::InvalidArgument => {
            Some(anyhow::Error::new(PermanentRefusal(message.to_string())))
        }
        _ => Some(anyhow::Error::new(HealableRefusal(message.to_string()))),
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::refusal_for;
    use agent_api::providerevents::{HealableRefusal, PermanentRefusal};

    fn kind(code: tonic::Code) -> &'static str {
        match refusal_for(code, "m") {
            None => "transport",
            Some(e) if e.downcast_ref::<PermanentRefusal>().is_some() => "permanent",
            Some(e) if e.downcast_ref::<HealableRefusal>().is_some() => "healable",
            Some(_) => "other",
        }
    }

    #[test]
    fn only_transport_codes_are_retried_in_place() {
        assert_eq!(kind(tonic::Code::Unavailable), "transport");
        assert_eq!(kind(tonic::Code::DeadlineExceeded), "transport");
        assert_eq!(kind(tonic::Code::Cancelled), "transport");
    }

    /// A Control Plane that accepts the connection and never answers: the call
    /// ends at its deadline and is retried as a transport failure.
    #[tokio::test]
    async fn a_silent_control_plane_ends_the_call_at_its_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let silent = tokio::spawn(async move {
            let _open = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client =
            super::controlplanev1::control_plane_service_client::ControlPlaneServiceClient::new(
                channel,
            );
        let call = super::submit_envelope(
            &mut client,
            "provider",
            Default::default(),
            std::time::Duration::from_millis(200),
        );
        let error = tokio::time::timeout(std::time::Duration::from_secs(10), call)
            .await
            .expect("the call must end at its own deadline")
            .unwrap_err();
        assert!(error.downcast_ref::<PermanentRefusal>().is_none());
        assert!(error.downcast_ref::<HealableRefusal>().is_none());
        silent.abort();
    }

    #[test]
    fn a_taken_sequence_or_an_invalid_entry_stops_for_good() {
        assert_eq!(kind(tonic::Code::AlreadyExists), "permanent");
        assert_eq!(kind(tonic::Code::InvalidArgument), "permanent");
    }

    /// EA10: these used to be retried in place and held every workload.
    #[test]
    fn every_other_status_parks_the_subject() {
        for code in [
            tonic::Code::PermissionDenied,
            tonic::Code::NotFound,
            tonic::Code::ResourceExhausted,
            tonic::Code::Unimplemented,
            tonic::Code::Aborted,
            tonic::Code::Unknown,
            tonic::Code::FailedPrecondition,
            tonic::Code::Unauthenticated,
            tonic::Code::Internal,
        ] {
            assert_eq!(kind(code), "healable", "{code:?}");
        }
    }
}
