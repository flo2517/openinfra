//! The helper's view of Docker: one read-only call, `inspect`.

use std::collections::HashMap;

use bollard::Docker;

use crate::helper::{Container, Containers};

pub struct DockerContainers(Docker);

impl DockerContainers {
    /// Honours `DOCKER_HOST`, like any Docker client.
    pub fn connect() -> Result<Self, bollard::errors::Error> {
        Docker::connect_with_local_defaults().map(Self)
    }
}

impl Containers for DockerContainers {
    async fn inspect(&self, id: &str) -> Result<Option<Container>, String> {
        match self.0.inspect_container(id, None).await {
            Ok(found) => {
                let pid = found
                    .state
                    .filter(|state| state.running == Some(true))
                    .and_then(|state| state.pid)
                    .and_then(|pid| u32::try_from(pid).ok())
                    .filter(|&pid| pid > 0);
                let labels: HashMap<String, String> = found
                    .config
                    .and_then(|config| config.labels)
                    .unwrap_or_default();
                Ok(Some(Container { pid, labels }))
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(None),
            Err(error) => Err(format!("Docker: {error}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a Docker daemon and a local image named by
    /// `OPENINFRA_MESH_TEST_IMAGE`, with a `sleep` command:
    /// `cargo test -p agent-mesh docker -- --ignored`
    #[tokio::test]
    #[ignore = "needs a Docker daemon"]
    async fn a_real_container_is_read_running_stopped_and_gone() {
        let image = std::env::var("OPENINFRA_MESH_TEST_IMAGE").expect("test image");
        let docker = |args: &[&str]| {
            let output = std::process::Command::new("docker")
                .args(args)
                .output()
                .expect("docker");
            assert!(output.status.success(), "docker {args:?}: {output:?}");
            String::from_utf8(output.stdout).unwrap().trim().to_string()
        };
        let id = docker(&[
            "run",
            "-d",
            "--network",
            "none",
            "--label",
            "openinfra.managed=true",
            "--label",
            "openinfra.lease_id=7",
            &image,
            "sleep",
            "600",
        ]);
        let containers = DockerContainers::connect().unwrap();

        let running = containers.inspect(&id).await.unwrap().expect("exists");
        assert!(running.pid.is_some_and(|pid| pid > 0));
        assert_eq!(running.labels["openinfra.lease_id"], "7");
        assert_eq!(running.labels["openinfra.managed"], "true");

        docker(&["kill", &id]);
        let stopped = containers.inspect(&id).await.unwrap().expect("exists");
        assert_eq!(stopped.pid, None);

        docker(&["rm", &id]);
        assert_eq!(containers.inspect(&id).await.unwrap(), None);
    }
}
