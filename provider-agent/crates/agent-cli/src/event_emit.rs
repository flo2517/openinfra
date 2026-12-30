//! Sends the Agent's provider-signed event log entries to the Control Plane
//! (ADR-039 §3, Amendment 1, issue #339).
//!
//! The entries are built and signed by `agent_api::providerevents`. This
//! module only supplies the transport: it reuses the same mTLS failover
//! connection the heartbeat path uses, and calls `SubmitProviderEvent`.

use crate::{
    connect_control_plane_of, connect_control_plane_with_identity, control_plane_client_identity,
};
use agent_api::openinfra::{controlplane::v1 as controlplanev1, shared::v1 as sharedv1};
use agent_api::providerevents::{
    EventSubmitter, HealableRefusal, PermanentRefusal, ProviderHeadSource,
};
use agent_core::{local_state::LocalState, AgentConfig, EndpointScope};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long one call waits for the Control Plane's answer. Without it, a
/// Control Plane that keeps the connection open and never answers would hold
/// the single event worker, and with it every workload's entries.
const EVENT_CALL_DEADLINE: Duration = Duration::from_secs(15);

/// ADR-064 Amendment 2: with several Portals, a workload's entries go to its
/// own Portal's addresses only. `None`: one Portal, any address. A workload of
/// no Portal's account is parked and sent nowhere.
fn entry_account(
    config: &AgentConfig,
    state: &LocalState,
    subject_id: &[u8],
) -> Result<Option<[u8; 32]>> {
    if config.control_plane.portals.is_empty() {
        return Ok(None);
    }
    let workload_id = config.agent.id.as_deref().and_then(|provider_id| {
        std::str::from_utf8(subject_id)
            .ok()?
            .strip_prefix(provider_id)?
            .strip_prefix(':')
    });
    let account = match workload_id {
        Some(workload_id) => state.workload_account(workload_id)?,
        None => None,
    };
    let tied =
        account.filter(|account| {
            config.control_plane.endpoint_list().iter().any(|url| {
                config.control_plane.endpoint_scope(url) == EndpointScope::Account(*account)
            })
        });
    match tied {
        Some(account) => Ok(Some(account)),
        None => Err(anyhow::Error::new(HealableRefusal(
            "no Control Plane endpoint belongs to this workload's account".to_string(),
        ))),
    }
}

/// How long a Portal that did not answer is left alone.
const SILENT_PORTAL_PAUSE: Duration = Duration::from_secs(60);

/// With several Portals: those that did not answer. Their entries are parked at
/// once meanwhile, so that each does not cost that Portal's worker a time-out.
/// The other Portals' entries have workers of their own.
#[derive(Clone, Default)]
pub struct SilentPortals(Arc<Mutex<HashMap<[u8; 32], Instant>>>);

impl SilentPortals {
    fn accounts(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Instant>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn check(&self, account: Option<[u8; 32]>, now: Instant) -> Result<()> {
        let silent = account.is_some_and(|account| {
            self.accounts()
                .get(&account)
                .is_some_and(|since| now.saturating_duration_since(*since) < SILENT_PORTAL_PAUSE)
        });
        if silent {
            return Err(anyhow::Error::new(HealableRefusal(
                "this workload's Portal did not answer a moment ago".to_string(),
            )));
        }
        Ok(())
    }

    /// With several Portals, one that cannot be reached parks its own entries,
    /// so that the others' are not held behind them.
    fn settle<T>(&self, account: Option<[u8; 32]>, result: Result<T>, now: Instant) -> Result<T> {
        let Some(account) = account else {
            return result;
        };
        let unanswered = result.as_ref().err().is_some_and(|error| {
            error.downcast_ref::<HealableRefusal>().is_none()
                && error.downcast_ref::<PermanentRefusal>().is_none()
        });
        if !unanswered {
            self.accounts().remove(&account);
            return result;
        }
        self.accounts().insert(account, now);
        result.map_err(|error| anyhow::Error::new(HealableRefusal(format!("{error:#}"))))
    }
}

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
    pub silent: SilentPortals,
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
        let account = entry_account(&self.config, &self.state, &envelope.subject_id)?;
        self.silent.check(account, Instant::now())?;
        let identity_override = control_plane_client_identity(&self.state, account)?;
        let sent = async {
            let (channel, _index) = connect_control_plane_of(&self.config, account, |url| {
                let identity_override = identity_override.clone();
                let settings = &self.config.control_plane;
                async move {
                    connect_control_plane_with_identity(settings, &url, dev, identity_override)
                        .await
                }
            })
            .await?;
            let mut client =
                controlplanev1::control_plane_service_client::ControlPlaneServiceClient::new(
                    channel,
                );
            submit_envelope(&mut client, &provider_id, envelope, EVENT_CALL_DEADLINE).await
        }
        .await;
        let event_id = self.silent.settle(account, sent, Instant::now())?;
        tracing::debug!(event_id = %event_id, "provider event accepted");
        Ok(())
    }

    fn lane(&self, subject_id: &[u8]) -> Option<[u8; 32]> {
        // A workload of no Portal's account is sent nowhere, and waits in the
        // lane of no Portal.
        entry_account(&self.config, &self.state, subject_id)
            .ok()
            .flatten()
    }
}

/// Reads this Agent's stored head from the Control Plane
/// (`GetProviderSubjectHead`, read-only). Uses the same connection as submit.
pub struct ControlPlaneHeadSource {
    pub config: AgentConfig,
    pub dev: bool,
    pub state: Arc<LocalState>,
    pub silent: SilentPortals,
}

#[async_trait]
impl ProviderHeadSource for ControlPlaneHeadSource {
    async fn stored_head(&self, subject_id: &[u8]) -> Result<Option<sharedv1::EventEnvelope>> {
        let account = entry_account(&self.config, &self.state, subject_id)?;
        self.silent.check(account, Instant::now())?;
        let head = self.read_head(account, subject_id).await;
        self.silent.settle(account, head, Instant::now())
    }
}

impl ControlPlaneHeadSource {
    async fn read_head(
        &self,
        account: Option<[u8; 32]>,
        subject_id: &[u8],
    ) -> Result<Option<sharedv1::EventEnvelope>> {
        let provider_id = self
            .config
            .agent
            .id
            .clone()
            .context("provider is not joined; no provider id to read under")?;
        let dev = self.dev;
        let identity_override = control_plane_client_identity(&self.state, account)?;
        let (channel, _index) = connect_control_plane_of(&self.config, account, |url| {
            let identity_override = identity_override.clone();
            let settings = &self.config.control_plane;
            async move {
                connect_control_plane_with_identity(settings, &url, dev, identity_override).await
            }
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

#[cfg(test)]
mod portal_tests {
    use super::*;
    use agent_core::local_state::{WorkloadPhase, WorkloadRecord, WorkloadRuntime};

    fn record(workload_id: &str, lease_id: &str, tenant: Option<[u8; 32]>) -> WorkloadRecord {
        WorkloadRecord {
            tenant,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image: String::new(),
            spec_hash: [0; 32],
            container_id: None,
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: None,
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        }
    }

    #[test]
    fn an_address_is_told_only_about_its_own_accounts_workloads() {
        let (a, b) = ("https://cp-a:50051", "https://cp-b:50051");
        let mut config: AgentConfig = serde_yaml::from_str(
            "agent: {id: provider, protocol_version: '1', agent_version: '0.1.0'}\n\
             security: {key_path: identity.key}\n\
             control_plane: {endpoints: ['https://cp-a:50051', 'https://cp-b:50051']}\n",
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state = LocalState::open(dir.path()).unwrap();
        for record in [
            record("by-record", "1", Some([1; 32])),
            record("by-lease", "2", None),
            record("theirs", "3", Some([2; 32])),
            record("nobodys", "4", None),
        ] {
            state.reserve_workload(&record, 8).unwrap();
        }
        state.note_lease_consumer("2", [1; 32]).unwrap();

        assert_eq!(crate::workloads_shown_to(&config, a, &state), None);
        assert_eq!(
            entry_account(&config, &state, b"provider:nobodys").unwrap(),
            None
        );

        let group = |account: u8, url: &str| agent_core::PortalGroup {
            account: hex::encode([account; 32]),
            keys: vec![hex::encode([account + 10; 32])],
            endpoints: vec![url.to_string()],
            server_name: Some(format!("cp-{account}")),
            ca_file: None,
        };
        config.control_plane.portals = vec![group(1, a), group(2, b)];
        let shown = |url| {
            let mut ids: Vec<String> = crate::workloads_shown_to(&config, url, &state)
                .unwrap()
                .into_iter()
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(shown(a), ["by-lease", "by-record"]);
        assert_eq!(shown(b), ["theirs"]);
        assert!(shown("https://elsewhere:1").is_empty());

        assert_eq!(
            entry_account(&config, &state, b"provider:by-lease").unwrap(),
            Some([1; 32])
        );
        assert_eq!(
            entry_account(&config, &state, b"provider:theirs").unwrap(),
            Some([2; 32])
        );
        for subject in ["provider:nobodys", "provider:absent", "other:theirs"] {
            let error = entry_account(&config, &state, subject.as_bytes()).unwrap_err();
            assert!(
                error.downcast_ref::<HealableRefusal>().is_some(),
                "{subject}"
            );
        }
    }

    #[test]
    fn with_several_portals_a_silent_one_parks_its_own_entries_only() {
        let silent = SilentPortals::default();
        let now = Instant::now();
        let failed = || Err::<(), _>(anyhow::anyhow!("unreachable"));
        let parked = |error: anyhow::Error| error.downcast_ref::<HealableRefusal>().is_some();
        let (a, b) = (Some([1; 32]), Some([2; 32]));

        // One Portal: a transport failure is retried in place, as before.
        assert!(!parked(silent.settle(None, failed(), now).unwrap_err()));
        assert!(silent.check(None, now).is_ok());

        // Several: it parks, and that Portal alone is left alone for a while.
        assert!(parked(silent.settle(a, failed(), now).unwrap_err()));
        assert!(parked(silent.check(a, now).unwrap_err()));
        assert!(silent.check(b, now).is_ok());
        assert!(silent.check(a, now + SILENT_PORTAL_PAUSE).is_ok());

        // A refusal is an answer: it is kept as it is, and ends the pause.
        let refused = Err::<(), _>(anyhow::Error::new(PermanentRefusal("taken".to_string())));
        let kept = silent.settle(a, refused, now).unwrap_err();
        assert!(kept.downcast_ref::<PermanentRefusal>().is_some());
        assert!(silent.check(a, now).is_ok());
    }
}
