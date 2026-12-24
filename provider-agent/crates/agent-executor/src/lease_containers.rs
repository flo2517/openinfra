//! Which container of this Agent runs a lease, and where the ingress relay on this host reaches
//! it (ADR-069 Amendment 5).
//!
//! A workload's container is on one Docker network, its own: the shared workload bridge, or its
//! tenant's (ADR-079). The mesh interface (ADR-065) is put straight into the container's network
//! namespace, so Docker does not list it and the address here is never an overlay one. The
//! network policy lets the host open a connection to a container and hear the answer.

use std::net::IpAddr;
use std::sync::Arc;

use agent_chain::ingress_wiring::{RunningContainer, RunningContainers};
use agent_core::local_state::{LocalState, WorkloadPhase, WorkloadRecord, WorkloadRuntime};
use bollard::models::ContainerInspectResponse;
use bollard::Docker;
use tracing::info;

use crate::tenant_network::name_of as tenant_network_name;
use crate::{connect_docker, ExecutorError, TenantAccount, WORKLOAD_NETWORK_NAME};

/// The record of the one container that may serve the lease, and its id.
fn serving(records: &[WorkloadRecord]) -> Result<(&WorkloadRecord, &str), &'static str> {
    let record = match records {
        [] => return Err("no workload of this Agent holds the lease"),
        [record] => record,
        _ => return Err("more than one workload record holds the lease"),
    };
    if record.runtime != WorkloadRuntime::Container {
        return Err("the workload is not a container");
    }
    if record.phase != WorkloadPhase::Running {
        return Err("the workload is not running");
    }
    let id = record
        .container_id
        .as_deref()
        .ok_or("the workload has no container")?;
    Ok((record, id))
}

/// The network the workload's container was created on.
fn own_network(record: &WorkloadRecord) -> Result<String, &'static str> {
    if !record.tenant_network {
        return Ok(WORKLOAD_NETWORK_NAME.to_string());
    }
    let tenant = record
        .tenant
        .ok_or("the record names a tenant network and no tenant")?;
    Ok(tenant_network_name(TenantAccount::from_committed_lease(
        tenant,
    )))
}

/// What Docker says of the container `id`, when it runs and has one address on `network`.
fn reachable(
    id: &str,
    network: &str,
    inspect: ContainerInspectResponse,
) -> Result<RunningContainer, &'static str> {
    // Docker also answers to a name: only the very container of the record will do.
    if inspect.id.as_deref() != Some(id) {
        return Err("Docker answered for another container");
    }
    let state = inspect.state.ok_or("the container has no state")?;
    if state.running != Some(true) || state.paused == Some(true) || state.restarting == Some(true) {
        return Err("the container is not running");
    }
    let endpoint = inspect
        .network_settings
        .and_then(|settings| settings.networks)
        .and_then(|mut networks| networks.remove(network))
        .ok_or("the container is not on its workload network")?;
    let addresses: Vec<String> = [endpoint.ip_address, endpoint.global_ipv6_address]
        .into_iter()
        .flatten()
        .filter(|address| !address.is_empty())
        .collect();
    let [address] = <[String; 1]>::try_from(addresses)
        .map_err(|_| "the container has not exactly one address on its network")?;
    if address.parse::<IpAddr>().is_err() {
        return Err("the container's address is not an IP address");
    }
    let name = inspect.name.unwrap_or_default();
    Ok(RunningContainer {
        name: name.trim_start_matches('/').to_string(),
        id: id.to_string(),
        address,
    })
}

/// The Agent's answer to [`RunningContainers`], from its records and Docker.
pub struct LeaseContainers {
    docker: Docker,
    state: Arc<LocalState>,
}

impl LeaseContainers {
    pub fn connect(state: Arc<LocalState>) -> Result<Self, ExecutorError> {
        Ok(Self {
            docker: connect_docker().map_err(|error| ExecutorError::Engine(error.to_string()))?,
            state,
        })
    }

    /// `None`, with one log line saying why, when no container can be sent the lease's requests.
    async fn find(&self, lease: u64) -> Result<Option<RunningContainer>, ExecutorError> {
        // `to_string` is the one spelling of a lease number: "07" and "+7" are not lease 7.
        let records = self.state.workloads_for_lease(&lease.to_string())?;
        let none = |why: &str| {
            info!(lease, why, "no container to reach for this lease");
            Ok(None)
        };
        let (record, id) = match serving(&records) {
            Ok(found) => found,
            Err(why) => return none(why),
        };
        let network = match own_network(record) {
            Ok(network) => network,
            Err(why) => return none(why),
        };
        let inspect = match self.docker.inspect_container(id, None).await {
            Ok(inspect) => inspect,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => return none("Docker has no such container"),
            Err(error) => return Err(ExecutorError::Engine(error.to_string())),
        };
        match reachable(id, &network, inspect) {
            Ok(container) => Ok(Some(container)),
            Err(why) => none(why),
        }
    }
}

#[async_trait::async_trait]
impl RunningContainers for LeaseContainers {
    async fn running(&self, lease: u64) -> Result<Option<RunningContainer>, String> {
        self.find(lease).await.map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BollardEngine;
    use agent_chain::relay_link::RelayLink;
    use agent_chain::relay_wire::RelayLine;
    use bollard::models::{ContainerState, EndpointSettings, NetworkSettings};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::collections::HashMap;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const ID: &str = "c0ffee";

    fn record(workload: &str, lease: &str, phase: &str) -> WorkloadRecord {
        serde_json::from_value(json!({
            "workload_id": workload,
            "lease_id": lease,
            "image": "alpine",
            "spec_hash": vec![0u8; 32],
            "container_id": ID,
            "phase": phase,
        }))
        .expect("a record")
    }

    fn running(networks: &[(&str, &str, &str)]) -> ContainerInspectResponse {
        let networks: HashMap<String, EndpointSettings> = networks
            .iter()
            .map(|(name, v4, v6)| {
                let endpoint = EndpointSettings {
                    ip_address: Some(v4.to_string()),
                    global_ipv6_address: Some(v6.to_string()),
                    ..Default::default()
                };
                (name.to_string(), endpoint)
            })
            .collect();
        ContainerInspectResponse {
            id: Some(ID.to_string()),
            name: Some("/openinfra-w1".to_string()),
            state: Some(ContainerState {
                running: Some(true),
                ..Default::default()
            }),
            network_settings: Some(NetworkSettings {
                networks: Some(networks),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn only_one_running_container_record_serves_a_lease() {
        let one = [record("w1", "7", "Running")];
        assert_eq!(serving(&one).map(|(_, id)| id), Ok(ID));
        assert!(serving(&[]).is_err());
        let two = [record("w1", "7", "Running"), record("w2", "7", "Stopped")];
        assert!(serving(&two).is_err());
        for phase in [
            "Provisioning",
            "Stopping",
            "Stopped",
            "Failed",
            "Lost",
            "Fenced",
        ] {
            assert!(serving(&[record("w1", "7", phase)]).is_err(), "{phase}");
        }
        let mut bare = record("w1", "7", "Running");
        bare.container_id = None;
        assert!(serving(&[bare]).is_err());
    }

    #[test]
    fn the_address_is_the_one_on_the_workloads_own_network() {
        let mut record = record("w1", "7", "Running");
        assert_eq!(own_network(&record), Ok(WORKLOAD_NETWORK_NAME.to_string()));
        record.tenant_network = true;
        assert!(own_network(&record).is_err());
        record.tenant = Some([9; 32]);
        let tenant = own_network(&record).expect("a tenant network");
        assert_eq!(
            tenant,
            tenant_network_name(TenantAccount::from_committed_lease([9; 32]))
        );

        // A second network is never the one chosen.
        let both = running(&[("other", "172.30.0.9", ""), (&tenant, "172.31.0.2", "")]);
        let found = reachable(ID, &tenant, both).expect("reachable");
        assert_eq!(
            found,
            RunningContainer {
                name: "openinfra-w1".to_string(),
                id: ID.to_string(),
                address: "172.31.0.2".to_string(),
            }
        );
    }

    #[test]
    fn a_container_that_cannot_be_reached_is_none() {
        let network = WORKLOAD_NETWORK_NAME;
        let on = |v4, v6| running(&[(network, v4, v6)]);
        assert!(reachable(ID, network, on("172.20.0.2", "")).is_ok());
        assert!(reachable(ID, network, on("", "")).is_err(), "no address");
        assert!(reachable(ID, network, on("172.20.0.2", "fd00::2")).is_err());
        assert!(reachable(ID, network, on("a name", "")).is_err());
        assert!(reachable(ID, network, running(&[])).is_err());
        assert!(reachable("c0ffe", network, on("172.20.0.2", "")).is_err());
        for (running, paused, restarting) in [
            (false, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            let mut inspect = on("172.20.0.2", "");
            inspect.state = Some(ContainerState {
                running: Some(running),
                paused: Some(paused),
                restarting: Some(restarting),
                ..Default::default()
            });
            assert!(reachable(ID, network, inspect).is_err());
        }
    }

    /// The address found on the host's real Docker answers a connection from the host.
    #[tokio::test]
    async fn docker_integration_finds_a_leases_container() {
        let Ok(image) = std::env::var("OPENINFRA_TEST_DOCKER_IMAGE") else {
            return;
        };
        let directory = tempfile::tempdir().expect("directory");
        let state = Arc::new(LocalState::open(directory.path().join("state")).expect("state"));
        let engine = BollardEngine::connect().expect("connect Docker");
        let docker = engine.docker.clone();
        BollardEngine::ensure_workload_network(&docker)
            .await
            .expect("the workload network");
        let config = bollard::container::Config {
            image: Some(image),
            cmd: Some(
                ["nc", "-lk", "-p", "8080", "-e", "cat"]
                    .map(String::from)
                    .to_vec(),
            ),
            host_config: Some(bollard::models::HostConfig {
                network_mode: Some(WORKLOAD_NETWORK_NAME.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let container = docker
            .create_container::<String, String>(None, config)
            .await
            .expect("create")
            .id;
        docker
            .start_container::<String>(&container, None)
            .await
            .expect("start");
        let mut workload = record("w1", "7", "Running");
        workload.container_id = Some(container.clone());
        state.reserve_workload(&workload, 1).expect("store");
        let containers = LeaseContainers::connect(state).expect("connect Docker");

        let found = containers.running(7).await;
        let mut reached = false;
        if let Ok(Some(found)) = &found {
            let address = format!("{}:8080", found.address);
            for _ in 0..50 {
                reached = tokio::net::TcpStream::connect(&address).await.is_ok();
                if reached {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        let other = containers.running(8).await;
        let _ = docker.kill_container::<String>(&container, None).await;
        let stopped = containers.running(7).await;
        let _ = docker.remove_container(&container, None).await;
        let gone = containers.running(7).await;

        let found = found.expect("Docker").expect("the lease's container");
        assert_eq!(found.id, container);
        assert!(reached, "no connection to {}", found.address);
        println!("reached: {}", found.address);
        assert_eq!(other, Ok(None));
        assert_eq!(stopped, Ok(None));
        assert_eq!(gone, Ok(None));
    }

    /// One gateway connection to the relay: the signed opening, then an HTTP request. `None` when
    /// the relay closes before it asks for the signature or answers nothing.
    async fn request(key: &SigningKey, line: &RelayLine) -> Option<String> {
        let mut relay = TcpStream::connect(&line.host_port).await.ok()?;
        let mut opening = vec![0x02];
        opening.extend_from_slice(&line.lease.to_le_bytes());
        opening.extend_from_slice(&line.gateway);
        opening.extend_from_slice(&line.digest);
        relay.write_all(&opening).await.ok()?;
        let mut nonce = [0; 32];
        relay.read_exact(&mut nonce).await.ok()?;
        let mut message = b"openinfra/ingress-preamble/v1\0".to_vec();
        for part in [&line.genesis, &line.gateway, &line.provider] {
            message.extend_from_slice(part);
        }
        message.extend_from_slice(&line.lease.to_le_bytes());
        message.extend_from_slice(&u16::try_from(line.host_port.len()).ok()?.to_le_bytes());
        message.extend_from_slice(line.host_port.as_bytes());
        message.extend_from_slice(&line.container_port.to_le_bytes());
        message.extend_from_slice(&line.digest);
        message.extend_from_slice(&nonce);
        relay.write_all(&key.sign(&message).to_bytes()).await.ok()?;
        relay
            .write_all(b"GET / HTTP/1.1\r\nHost: tenant\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut answer = Vec::new();
        relay.read_to_end(&mut answer).await.ok()?;
        (!answer.is_empty()).then(|| String::from_utf8_lossy(&answer).into_owned())
    }

    /// The relay (control-plane/cmd/ingressrelay) against the Agent's socket, to a container that
    /// answers HTTP on the host's real Docker: a signed request gets its page, and none once the
    /// container has stopped. Loopback only.
    #[tokio::test]
    async fn docker_integration_the_relay_serves_a_leases_container() {
        let (Ok(relay), Ok(image)) = (
            std::env::var("OPENINFRA_TEST_INGRESSRELAY"),
            std::env::var("OPENINFRA_TEST_HTTP_IMAGE"),
        ) else {
            return;
        };
        let directory = tempfile::tempdir().expect("directory");
        let state = Arc::new(LocalState::open(directory.path().join("state")).expect("state"));
        let engine = BollardEngine::connect().expect("connect Docker");
        let docker = engine.docker.clone();
        BollardEngine::ensure_workload_network(&docker)
            .await
            .expect("the workload network");
        let config = bollard::container::Config {
            image: Some(image),
            host_config: Some(bollard::models::HostConfig {
                network_mode: Some(WORKLOAD_NETWORK_NAME.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let container = docker
            .create_container::<String, String>(None, config)
            .await
            .expect("create")
            .id;
        docker
            .start_container::<String>(&container, None)
            .await
            .expect("start");
        let mut workload = record("w1", "7", "Running");
        workload.container_id = Some(container.clone());
        state.reserve_workload(&workload, 1).expect("store");
        let containers = Arc::new(LeaseContainers::connect(state).expect("connect Docker"));
        let found = containers
            .running(7)
            .await
            .expect("Docker")
            .expect("the lease's container");

        let socket = directory.path().join("ingress").join("relay.sock");
        let me = std::fs::metadata(directory.path()).expect("metadata").uid();
        // As in a deployment when this runs as root and OPENINFRA_TEST_RELAY_UID names the
        // relay's user: it enters through the socket folder's group. Otherwise it is this user.
        let other: Option<u32> = std::env::var("OPENINFRA_TEST_RELAY_UID")
            .ok()
            .map(|uid| uid.parse().expect("a user id"));
        if let Some(group) = other {
            let folder = socket.parent().expect("a folder");
            std::fs::create_dir(folder).expect("the socket folder");
            std::os::unix::fs::chown(folder, None, Some(group)).expect("the relay's group");
            for (path, mode) in [(directory.path(), 0o711), (folder, 0o710)] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                    .expect("permissions");
            }
        }
        let relay_uid = other.unwrap_or(me);
        let link = RelayLink::listen(&socket, relay_uid, containers).expect("listen");
        // A free loopback port for the relay's P.
        let published = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a port")
            .to_string();
        let gateway = SigningKey::from_bytes(&[7; 32]);
        let line = RelayLine {
            lease: 7,
            host_port: published.clone(),
            container: format!("{}:8080", found.address),
            container_id: found.id.clone(),
            container_port: 8080,
            genesis: [1; 32],
            provider: [2; 32],
            gateway: [3; 32],
            gateway_key: gateway.verifying_key().to_bytes(),
            digest: [5; 32],
            expires: i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("a clock")
                    .as_secs(),
            )
            .expect("a time")
                + 600,
        };
        link.set(line.clone()).expect("a line");
        let mut command = tokio::process::Command::new(relay);
        command
            .args(["--listen", &published, "--agent-uid", &me.to_string()])
            .arg("--agent-socket")
            .arg(&socket)
            .kill_on_drop(true);
        if let Some(uid) = other {
            command.uid(uid).gid(uid);
        }
        let _relay = command.spawn().expect("start the relay");

        let mut page = None;
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            page = request(&gateway, &line).await;
            if page.is_some() {
                break;
            }
        }
        let unsigned = request(&SigningKey::from_bytes(&[8; 32]), &line).await;
        let endpoint = link.endpoint(7);
        docker
            .kill_container::<String>(&container, None)
            .await
            .expect("stop");
        tokio::time::sleep(agent_chain::relay_link::WATCH_EVERY * 2).await;
        let stopped = request(&gateway, &line).await;
        let ended = link.endpoint(7);
        let still_connected = link.connected();
        let _ = docker.remove_container(&container, None).await;

        let page = page.expect("an answer through the relay");
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        println!("served: {}", page.lines().next().unwrap_or_default());
        assert_eq!(unsigned, None, "another key gets nothing");
        assert_eq!(endpoint, Some((published, 8080)));
        assert_eq!(stopped, None, "nothing once the container stopped");
        assert_eq!(ended, None);
        assert!(still_connected, "the relay stays on the same link");
    }
}
