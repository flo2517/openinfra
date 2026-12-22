//! ADR-079: what only a local development deployment may do (the disk quota
//! waiver of §5, and the VM backend).

use agent_chain::delivery::non_public_address_reason;

/// True only if there is at least one Control Plane endpoint and every
/// address of every one is loopback or private. Anything that cannot be
/// read or resolved counts as public.
pub async fn is_local_deployment(endpoints: &[String]) -> bool {
    if endpoints.is_empty() {
        return false;
    }
    for endpoint in endpoints {
        let Ok(uri) = endpoint.parse::<tonic::transport::Uri>() else {
            return false;
        };
        let Some(host) = uri.host() else {
            return false;
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = uri.port_u16().unwrap_or(443);
        let Ok(addresses) = tokio::net::lookup_host((host, port)).await else {
            return false;
        };
        let mut addresses = addresses.peekable();
        if addresses.peek().is_none()
            || addresses.any(|address| non_public_address_reason(address.ip()).is_none())
        {
            return false;
        }
    }
    true
}

/// The network policy does not cover virtual machines' interfaces yet, so the VM
/// backend is refused outside a local deployment.
pub async fn check_vm_backend(vm_enabled: bool, endpoints: &[String]) -> anyhow::Result<()> {
    if vm_enabled && !is_local_deployment(endpoints).await {
        anyhow::bail!(
            "executor.vm_enabled (OPENINFRA_AGENT_VM_ENABLED) is refused: the workload network \
             policy does not cover virtual machines yet (ADR-079), so the VM backend runs only \
             when every Control Plane endpoint is local"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local(endpoints: &[&str]) -> bool {
        let endpoints: Vec<String> = endpoints.iter().map(|value| value.to_string()).collect();
        is_local_deployment(&endpoints).await
    }

    #[tokio::test]
    async fn the_vm_backend_needs_a_local_deployment() {
        let public = ["https://93.184.216.34:50051".to_string()];
        let local = ["https://127.0.0.1:50051".to_string()];
        let error = check_vm_backend(true, &public)
            .await
            .expect_err("public")
            .to_string();
        assert!(error.contains("vm_enabled"), "{error}");
        check_vm_backend(true, &local).await.expect("development");
        check_vm_backend(false, &public).await.expect("off");
    }

    #[tokio::test]
    async fn only_loopback_and_private_control_planes_are_local() {
        assert!(local(&["https://127.0.0.1:50051"]).await);
        assert!(local(&["http://[::1]:50051", "https://192.168.1.4:50051"]).await);
        assert!(!local(&["https://93.184.216.34:50051"]).await);
        assert!(!local(&["https://127.0.0.1:50051", "https://93.184.216.34:50051"]).await);
        assert!(!local(&[]).await);
        assert!(!local(&["not a uri"]).await);
    }
}
