//! `openinfra-mesh-helper`: the privileged half of the mesh (ADR-065 §5).
//!
//! Runs on the host, in its network and PID namespaces, with `ip`, `wg`,
//! `nsenter`, Docker's socket, and no more than CAP_NET_ADMIN, CAP_SYS_ADMIN
//! (to enter namespaces), CAP_SYS_PTRACE (to open a container's) and CAP_CHOWN
//! (to give its socket to the Agent's group). Access to Docker's socket is root
//! on the host, whatever the helper does with it (it only inspects).
//!
//! Configuration, all from the environment:
//! - `OPENINFRA_MESH_AGENT_UID` (required): the only user it answers.
//! - `OPENINFRA_MESH_AGENT_GID` (required): group given access to the socket.
//! - `OPENINFRA_MESH_SOCKET` (default `/run/openinfra/mesh.sock`), in a
//!   directory only root can write to and that no container mounts.
//! - `OPENINFRA_MESH_PORTS` (default `51820-51999`).

use std::path::PathBuf;
use std::sync::Arc;

use agent_mesh::addressing::port_range;
use agent_mesh::docker::DockerContainers;
use agent_mesh::helper::{in_host_network_namespace, serve, Helper, LinkKind};
use agent_mesh::socket::listen;
use anyhow::{bail, Context};

fn required_id(name: &str) -> anyhow::Result<u32> {
    std::env::var(name)
        .with_context(|| format!("{name} is required"))?
        .parse()
        .with_context(|| format!("{name} is not a numeric id"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let agent_uid = required_id("OPENINFRA_MESH_AGENT_UID")?;
    let agent_gid = required_id("OPENINFRA_MESH_AGENT_GID")?;
    let socket = PathBuf::from(
        std::env::var("OPENINFRA_MESH_SOCKET")
            .unwrap_or_else(|_| "/run/openinfra/mesh.sock".into()),
    );
    let ports =
        port_range(&std::env::var("OPENINFRA_MESH_PORTS").unwrap_or_else(|_| "51820-51999".into()))
            .map_err(|error| anyhow::anyhow!("OPENINFRA_MESH_PORTS: {error}"))?;

    // Elsewhere, "the host's namespace" would not be the one it refuses.
    if !in_host_network_namespace()
        .context("comparing network namespaces with PID 1 (needs CAP_SYS_PTRACE)")?
    {
        bail!("not in the host network namespace");
    }
    let containers = DockerContainers::connect().context("connecting to Docker")?;
    let listener = listen(&socket, 0, agent_gid)
        .with_context(|| format!("listening on {}", socket.display()))?;
    // Beside the socket, in the directory only root can write to.
    let leases = socket.with_file_name("mesh-leases.json");
    let helper = Helper::new(containers, ports, LinkKind::Kernel)
        .remembering(leases.clone())
        .with_context(|| format!("reading {}", leases.display()))?;
    let helper = Arc::new(helper);
    tracing::info!(socket = %socket.display(), "mesh helper listening");
    serve(helper, listener, agent_uid).await?;
    Ok(())
}
