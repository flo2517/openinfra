//! ADR-079 §5: where the development disk quota waiver is honoured.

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

#[cfg(test)]
mod tests {
    use super::*;

    async fn local(endpoints: &[&str]) -> bool {
        let endpoints: Vec<String> = endpoints.iter().map(|value| value.to_string()).collect();
        is_local_deployment(&endpoints).await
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
