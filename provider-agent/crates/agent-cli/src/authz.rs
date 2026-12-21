//! Per-RPC authorization of the Agent's gRPC server (ADR-027 Amendment 1).
//!
//! `mtls` decides who may open a session; this decides what each caller may
//! ask for. A pinned Portal key may call every RPC. A Network Validator key
//! may call the challenge RPCs of ADR-013 and nothing else. Anyone else may
//! call nothing. The rule is deny-by-default on the request path, so an RPC
//! added later is Portal-only until it is listed here.

use crate::mtls::{extract_ed25519_raw_public_key, LivePortalKeys, ValidatorAllowlist};
use agent_core::{AgentConfig, ChainMode, PortalKeys};
use anyhow::{Context as _, Result};
use std::convert::Infallible;
use std::task::{Context, Poll};
use std::time::Duration;
use tonic::body::BoxBody;
use tonic::codegen::{http, BoxFuture, Service};
use tonic::server::NamedService;
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::Status;
use tracing::{error, info, warn};

/// The RPCs a Network Validator needs (ADR-013 §3, ADR-015).
const VALIDATOR_RPCS: [&str; 3] = [
    "/openinfra.agent.v1.ProviderAgentService/HealthCheck",
    "/openinfra.agent.v1.ProviderAgentService/MeasureBandwidth",
    "/openinfra.agent.v1.ProviderAgentService/SolveChallenge",
];

/// Loads the pinned Portal keys at start-up, failing closed.
///
/// Without a key no Portal can reach the Agent. In `off` and `verify` modes
/// work only arrives from a Portal, so starting would leave a provider that
/// heartbeats and refuses everything: that is a start-up error instead. A
/// `pull` Agent takes its work from the chain (ADR-044), so it starts and
/// refuses every Portal RPC.
pub fn startup_portal_keys(config: &AgentConfig) -> Result<PortalKeys> {
    let portals = config
        .control_plane
        .load_portal_keys()
        .context("load the pinned Portal keys")?;
    if portals.is_empty() {
        const HOW: &str = "set control_plane.portal_keys (or portal_keys_file, or \
             OPENINFRA_AGENT_PORTAL_KEYS_FILE) to the public key each of your Portals \
             publishes (`controlplane-admin portal-key` on the Portal host)";
        if config.chain.chain_mode != ChainMode::Pull {
            anyhow::bail!("no Portal key is configured: {HOW}");
        }
        warn!("no Portal key is configured: every Portal RPC will be refused. To accept a Portal, {HOW}");
    }
    Ok(portals)
}

/// How often a running Agent re-reads its Portal keys.
const RELOAD_INTERVAL: Duration = Duration::from_secs(5);

/// Longest request path written to the log.
const LOGGED_PATH_CHARS: usize = 128;

/// Applies one re-read of the configuration to the running set. A source that
/// cannot be read or parsed empties the set until the next good read: an
/// operator removing a key must never keep it active because of a typo
/// elsewhere in the same file. `last_error` keeps each problem to one log line.
fn apply_reload(
    portals: &LivePortalKeys,
    loaded: Result<PortalKeys>,
    last_error: &mut Option<String>,
) {
    match loaded {
        Ok(keys) => {
            *last_error = None;
            if portals.replace(keys) {
                info!(portal_keys = portals.len(), "Portal keys changed");
            }
        }
        Err(problem) => {
            portals.replace(PortalKeys::default());
            let problem = format!("{problem:#}");
            if last_error.as_ref() != Some(&problem) {
                error!(error = %problem, "cannot read the Portal keys: every Portal RPC is refused until this is fixed");
                *last_error = Some(problem);
            }
        }
    }
}

/// Keeps `portals` in step with what `load` reads.
pub fn spawn_reload(
    portals: LivePortalKeys,
    load: impl Fn() -> Result<PortalKeys> + Send + 'static,
) {
    tokio::spawn(async move {
        let mut last_error = None;
        loop {
            tokio::time::sleep(RELOAD_INTERVAL).await;
            apply_reload(&portals, load(), &mut last_error);
        }
    });
}

/// Wraps the gRPC service with the caller check.
#[derive(Clone)]
pub struct Authorized<S> {
    inner: S,
    portals: LivePortalKeys,
    validators: ValidatorAllowlist,
}

impl<S> Authorized<S> {
    pub fn new(inner: S, portals: LivePortalKeys, validators: ValidatorAllowlist) -> Self {
        Self {
            inner,
            portals,
            validators,
        }
    }

    /// Both key sets are read on every request, so a removed Portal key or a
    /// validator that leaves the active set loses access on connections it
    /// already holds.
    fn permits(&self, caller: Option<[u8; 32]>, path: &str) -> bool {
        match caller {
            Some(key) if self.portals.contains(&key) => true,
            Some(key) if self.validators.contains(&key) => VALIDATOR_RPCS.contains(&path),
            _ => false,
        }
    }
}

fn caller_key<B>(request: &http::Request<B>) -> Option<[u8; 32]> {
    let certificates = request
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()?
        .peer_certs()?;
    extract_ed25519_raw_public_key(certificates.first()?.as_ref())
}

impl<S> Service<http::Request<BoxBody>> for Authorized<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = Infallible>,
    S::Future: Send + 'static,
{
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        if self.permits(caller_key(&request), request.uri().path()) {
            return Box::pin(self.inner.call(request));
        }
        // The path is the caller's text: log a bounded prefix of it.
        let path: String = request
            .uri()
            .path()
            .chars()
            .take(LOGGED_PATH_CHARS)
            .collect();
        warn!(%path, "RPC refused: caller not authorized");
        Box::pin(async {
            Ok(Status::permission_denied("caller is not authorized for this RPC").into_http())
        })
    }
}

impl<S: NamedService> NamedService for Authorized<S> {
    const NAME: &'static str = S::NAME;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtls::{install_default_crypto_provider, serve_incoming};
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, PKCS_ED25519,
    };
    use std::net::SocketAddr;
    use tonic::codec::ProstCodec;
    use tonic::transport::{Certificate as TlsCertificate, ClientTlsConfig, Endpoint, Identity};
    use tonic::Code;

    const SERVICE: &str = "openinfra.agent.v1.ProviderAgentService";

    /// Stands in for the real service: any request that gets past the check
    /// answers `Unimplemented`.
    #[derive(Clone)]
    struct Reached;

    impl Service<http::Request<BoxBody>> for Reached {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: http::Request<BoxBody>) -> Self::Future {
            Box::pin(async { Ok(Status::unimplemented("reached").into_http()) })
        }
    }

    impl NamedService for Reached {
        const NAME: &'static str = SERVICE;
    }

    /// Every RPC of the contract, read from the `.proto` so a new one is
    /// covered without editing this test.
    fn all_rpcs() -> Vec<String> {
        let rpcs: Vec<String> =
            include_str!("../../../../protocol/proto/openinfra/agent/v1/agent.proto")
                .lines()
                .filter_map(|line| line.trim().strip_prefix("rpc "))
                .filter_map(|rest| rest.split('(').next())
                .map(|name| format!("/{SERVICE}/{}", name.trim()))
                .collect();
        assert!(rpcs.len() >= 11, "parsed too few RPCs: {rpcs:?}");
        rpcs
    }

    struct Client {
        certificate_pem: String,
        key_pem: String,
        raw_key: [u8; 32],
    }

    fn key_pair() -> KeyPair {
        KeyPair::generate_for(&PKCS_ED25519).unwrap()
    }

    fn client(common_name: &str, issuer: Option<(&Certificate, &KeyPair)>) -> Client {
        let key = key_pair();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let certificate = match issuer {
            Some((ca, ca_key)) => params.signed_by(&key, ca, ca_key).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        Client {
            certificate_pem: certificate.pem(),
            key_pem: key.serialize_pem(),
            raw_key: key.public_key_raw().try_into().unwrap(),
        }
    }

    fn ca() -> (Certificate, KeyPair) {
        let key = key_pair();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        (params.self_signed(&key).unwrap(), key)
    }

    struct Agent {
        address: SocketAddr,
        server_certificate_pem: String,
    }

    async fn start_agent(portals: LivePortalKeys, validators: ValidatorAllowlist) -> Agent {
        install_default_crypto_provider();
        let key = key_pair();
        let certificate = CertificateParams::new(vec!["agent.local".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let incoming = serve_incoming(
            address,
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            portals.clone(),
            validators.clone(),
        )
        .await
        .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(Authorized::new(Reached, portals, validators))
                .serve_with_incoming(incoming),
        );
        Agent {
            address,
            server_certificate_pem: certificate.pem(),
        }
    }

    fn channel(agent: &Agent, client: Option<&Client>) -> tonic::transport::Channel {
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(TlsCertificate::from_pem(&agent.server_certificate_pem))
            .domain_name("agent.local");
        if let Some(client) = client {
            tls = tls.identity(Identity::from_pem(&client.certificate_pem, &client.key_pem));
        }
        Endpoint::from_shared(format!("https://{}", agent.address))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect_lazy()
    }

    async fn call(channel: &tonic::transport::Channel, path: &str) -> Code {
        let mut grpc = tonic::client::Grpc::new(channel.clone());
        if grpc.ready().await.is_err() {
            return Code::Unavailable;
        }
        grpc.unary(
            tonic::Request::new(()),
            path.parse().unwrap(),
            ProstCodec::<(), ()>::default(),
        )
        .await
        .expect_err("the stand-in service never succeeds")
        .code()
    }

    #[tokio::test]
    async fn every_pinned_portal_key_reaches_every_rpc() {
        let (ca_certificate, ca_key) = ca();
        // Two keys pinned at once: a second Portal, or a rotation in progress.
        let self_signed = client("portal", None);
        let ca_issued = client("portal-next", Some((&ca_certificate, &ca_key)));
        let agent = start_agent(
            PortalKeys::from_iter([self_signed.raw_key, ca_issued.raw_key]).into(),
            ValidatorAllowlist::new(),
        )
        .await;
        for portal in [&self_signed, &ca_issued] {
            let channel = channel(&agent, Some(portal));
            for rpc in all_rpcs() {
                assert_eq!(call(&channel, &rpc).await, Code::Unimplemented, "{rpc}");
            }
        }
    }

    #[tokio::test]
    async fn provider_certificate_unpinned_key_and_no_certificate_reach_no_rpc() {
        let (ca_certificate, ca_key) = ca();
        let portal = client("control-plane", Some((&ca_certificate, &ca_key)));
        // The shape of an enrollment leaf (ADR-027 §2): same CA, provider id
        // as the common name.
        let provider = client(&"ab".repeat(32), Some((&ca_certificate, &ca_key)));
        let unpinned = client("portal", None);
        let agent = start_agent(
            PortalKeys::from_iter([portal.raw_key]).into(),
            ValidatorAllowlist::new(),
        )
        .await;
        for caller in [Some(&provider), Some(&unpinned), None] {
            let channel = channel(&agent, caller);
            for rpc in all_rpcs() {
                let code = call(&channel, &rpc).await;
                assert_ne!(code, Code::Unimplemented, "{rpc} was reached");
            }
        }
    }

    #[tokio::test]
    async fn validator_reaches_only_the_challenge_rpcs_while_active() {
        let validator = client("network-validator", None);
        let validators = ValidatorAllowlist::new();
        validators.set([validator.raw_key]);
        let agent = start_agent(LivePortalKeys::default(), validators.clone()).await;
        let channel = channel(&agent, Some(&validator));
        for rpc in all_rpcs() {
            let expected = if VALIDATOR_RPCS.contains(&rpc.as_str()) {
                Code::Unimplemented
            } else {
                Code::PermissionDenied
            };
            assert_eq!(call(&channel, &rpc).await, expected, "{rpc}");
        }
        // Dropped from the active set: the open connection stops working too.
        validators.set([]);
        for rpc in VALIDATOR_RPCS {
            assert_eq!(call(&channel, rpc).await, Code::PermissionDenied, "{rpc}");
        }
    }

    #[test]
    fn a_session_without_an_authorized_key_is_permitted_nothing() {
        // The layer stands on its own, whatever the TLS verifier let through.
        let layer = Authorized::new(
            (),
            PortalKeys::from_iter([[1; 32]]).into(),
            ValidatorAllowlist::new(),
        );
        for rpc in all_rpcs() {
            assert!(!layer.permits(None, &rpc), "{rpc}");
            assert!(!layer.permits(Some([2; 32]), &rpc), "{rpc}");
            assert!(layer.permits(Some([1; 32]), &rpc), "{rpc}");
        }
    }

    #[test]
    fn every_validator_rpc_exists_in_the_contract() {
        let rpcs = all_rpcs();
        for rpc in VALIDATOR_RPCS {
            assert!(rpcs.iter().any(|known| known == rpc), "{rpc}");
        }
    }

    fn config(chain_mode: ChainMode, portal_keys: &[&str]) -> AgentConfig {
        let mut config: AgentConfig = serde_yaml::from_str(
            "agent: {id: null, protocol_version: '1', agent_version: '0.1.0'}\n\
             security: {key_path: identity.key}\n\
             control_plane: {endpoint: 'https://127.0.0.1:50051'}\n",
        )
        .unwrap();
        config.chain.chain_mode = chain_mode;
        config.control_plane.portal_keys = portal_keys.iter().map(|k| k.to_string()).collect();
        config
    }

    #[test]
    fn an_agent_without_a_portal_key_fails_closed() {
        // A config written before the field existed.
        for mode in [ChainMode::Off, ChainMode::Verify] {
            let error = startup_portal_keys(&config(mode, &[])).unwrap_err();
            assert!(error.to_string().contains("portal_keys"), "{error}");
        }
        assert!(startup_portal_keys(&config(ChainMode::Pull, &[]))
            .unwrap()
            .is_empty());
        let key = "11".repeat(32);
        assert_eq!(
            startup_portal_keys(&config(ChainMode::Off, &[&key]))
                .unwrap()
                .len(),
            1
        );
        assert!(startup_portal_keys(&config(ChainMode::Off, &["nonsense"])).is_err());
    }

    #[tokio::test]
    async fn a_removed_key_stops_working_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-keys");
        let old = client("portal", None);
        let new = client("portal-next", None);
        let mut settings = config(ChainMode::Off, &[]).control_plane;
        settings.portal_keys_file = Some(file.clone());
        let load = || settings.load_portal_keys().map_err(anyhow::Error::from);
        let write = |keys: &[&Client]| {
            let lines: Vec<String> = keys.iter().map(|c| hex::encode(c.raw_key)).collect();
            std::fs::write(&file, lines.join("\n")).unwrap();
        };

        write(&[&old]);
        let portals = LivePortalKeys::from(load().unwrap());
        let agent = start_agent(portals.clone(), ValidatorAllowlist::new()).await;
        let old_channel = channel(&agent, Some(&old));
        let rpc = format!("/{SERVICE}/Stop");
        assert_eq!(call(&old_channel, &rpc).await, Code::Unimplemented);

        // Rotation: the next key is added, then the old one removed.
        let mut last_error = None;
        write(&[&old, &new]);
        apply_reload(&portals, load(), &mut last_error);
        let new_channel = channel(&agent, Some(&new));
        assert_eq!(call(&new_channel, &rpc).await, Code::Unimplemented);
        write(&[&new]);
        apply_reload(&portals, load(), &mut last_error);
        // Refused on the connection it already holds, and on a new one.
        assert_eq!(call(&old_channel, &rpc).await, Code::PermissionDenied);
        assert_ne!(
            call(&channel(&agent, Some(&old)), &rpc).await,
            Code::Unimplemented
        );
        assert_eq!(call(&new_channel, &rpc).await, Code::Unimplemented);

        // An unreadable source keeps nobody, and a repaired one restores.
        std::fs::write(&file, "not a key").unwrap();
        apply_reload(&portals, load(), &mut last_error);
        assert_eq!(call(&new_channel, &rpc).await, Code::PermissionDenied);
        assert!(last_error.is_some());
        write(&[&new]);
        apply_reload(&portals, load(), &mut last_error);
        assert_eq!(call(&new_channel, &rpc).await, Code::Unimplemented);
        assert!(last_error.is_none());
    }
}
