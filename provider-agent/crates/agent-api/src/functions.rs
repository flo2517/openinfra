//! gRPC adapter for reserved-lease invocations (ADR-061 Stage 1).
//!
//! Only the tenant gate may reach this handler: it reads the verified account
//! from the request extensions (`VerifiedTenant`), which the gate inserts after
//! checking the ADR-067 signature. A request without it is refused.

use std::sync::Arc;

use agent_core::invocation::AdmitError;
use agent_core::invocation_service::{InvocationService, InvokeError, VerifiedTenant};
use tonic::{Request, Response, Status};

use crate::openinfra::functions::v1::{
    function_service_server::FunctionService, InvokeRequest, InvokeResponse,
};

/// The RPC path the tenant gate must list (`TENANT_RPCS`).
pub const INVOKE_PATH: &str = "/openinfra.functions.v1.FunctionService/Invoke";

pub struct FunctionGrpc {
    service: Arc<InvocationService>,
}

impl FunctionGrpc {
    pub fn new(service: Arc<InvocationService>) -> Self {
        Self { service }
    }
}

fn to_status(error: InvokeError) -> Status {
    match error {
        InvokeError::UnknownFunction => Status::not_found("no such function on this Agent"),
        InvokeError::LeaseNotLive => {
            Status::unavailable("the lease could not be confirmed live recently: try again later")
        }
        InvokeError::Admit(AdmitError::FunctionBusy | AdmitError::TenantBusy) => {
            Status::resource_exhausted("too many invocations running")
        }
        InvokeError::Meter(_) => Status::already_exists("this invocation was already recorded"),
        InvokeError::Timeout => Status::deadline_exceeded("the function ran past its time limit"),
        InvokeError::TargetFailed(message) => Status::internal(message),
    }
}

#[tonic::async_trait]
impl FunctionService for FunctionGrpc {
    async fn invoke(
        &self,
        request: Request<InvokeRequest>,
    ) -> Result<Response<InvokeResponse>, Status> {
        let tenant = request
            .extensions()
            .get::<VerifiedTenant>()
            .copied()
            .ok_or_else(|| Status::permission_denied("caller is not verified"))?;
        let req = request.into_inner();
        // The lease is the one the signature named (G1). A body that names another
        // lease is refused; a body with 0 is accepted.
        if req.lease_id != 0 && req.lease_id != tenant.lease_id {
            return Err(Status::permission_denied(
                "the request names a lease the signature does not cover",
            ));
        }
        let nonce: [u8; 16] = req
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("nonce must be 16 bytes"))?;
        let output = self
            .service
            .invoke(
                tenant.account,
                tenant.lease_id,
                nonce,
                &req.body,
                req.timeout_ms,
            )
            .await
            .map_err(to_status)?;
        Ok(Response::new(InvokeResponse { output }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::invocation_service::{InvocationTarget, ReservedFunction};

    struct Echo;
    #[async_trait::async_trait]
    impl InvocationTarget for Echo {
        async fn run(&self, _: u64, body: &[u8]) -> Result<Vec<u8>, String> {
            Ok(body.to_vec())
        }
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn service() -> Arc<InvocationService> {
        let f = ReservedFunction::new(7, 128, Arc::new(Echo)).unwrap();
        let service = InvocationService::new(vec![f]);
        // A finalized read showed the lease live just now (the handler marks it on registration).
        service.mark_live(7, now());
        Arc::new(service)
    }

    fn request(body: &[u8], nonce: Vec<u8>) -> InvokeRequest {
        InvokeRequest {
            lease_id: 7,
            nonce,
            body: body.to_vec(),
            timeout_ms: 1_000,
        }
    }

    #[tokio::test]
    async fn a_verified_request_runs_and_returns_the_output() {
        let handler = FunctionGrpc::new(service());
        let mut req = Request::new(request(b"hello", vec![1; 16]));
        req.extensions_mut().insert(VerifiedTenant {
            account: [9; 32],
            lease_id: 7,
        });
        let out = handler.invoke(req).await.unwrap().into_inner();
        assert_eq!(out.output, b"hello");
    }

    #[tokio::test]
    async fn a_request_without_the_gate_marker_is_refused_before_anything_runs() {
        let handler = FunctionGrpc::new(service());
        let req = Request::new(request(b"hello", vec![1; 16]));
        let err = handler.invoke(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn a_nonce_that_is_not_16_bytes_is_refused() {
        let handler = FunctionGrpc::new(service());
        let mut req = Request::new(request(b"x", vec![1; 15]));
        req.extensions_mut().insert(VerifiedTenant {
            account: [9; 32],
            lease_id: 7,
        });
        let err = handler.invoke(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn a_repeated_nonce_is_reported_as_already_recorded() {
        let handler = FunctionGrpc::new(service());
        for expected in [tonic::Code::Ok, tonic::Code::AlreadyExists] {
            let mut req = Request::new(request(b"x", vec![2; 16]));
            req.extensions_mut().insert(VerifiedTenant {
                account: [9; 32],
                lease_id: 7,
            });
            let code = match handler.invoke(req).await {
                Ok(_) => tonic::Code::Ok,
                Err(e) => e.code(),
            };
            assert_eq!(code, expected);
        }
    }

    /// Returns its own name, so a test can see which lease's function ran.
    struct Named(&'static str);
    #[async_trait::async_trait]
    impl InvocationTarget for Named {
        async fn run(&self, _: u64, _: &[u8]) -> Result<Vec<u8>, String> {
            Ok(self.0.as_bytes().to_vec())
        }
    }

    fn two_leases() -> Arc<InvocationService> {
        let seven = ReservedFunction::new(7, 128, Arc::new(Named("seven"))).unwrap();
        let nine = ReservedFunction::new(9, 128, Arc::new(Named("nine"))).unwrap();
        let service = InvocationService::new(vec![seven, nine]);
        service.mark_live(7, now());
        service.mark_live(9, now());
        Arc::new(service)
    }

    #[tokio::test]
    async fn the_verified_lease_decides_which_function_runs() {
        let handler = FunctionGrpc::new(two_leases());
        // Verified for lease 7 with no lease in the body: lease 7 runs.
        let mut req = Request::new(request(b"", vec![3; 16]));
        req.extensions_mut().insert(VerifiedTenant {
            account: [9; 32],
            lease_id: 7,
        });
        let out = handler.invoke(req).await.unwrap().into_inner();
        assert_eq!(out.output, b"seven");
    }

    #[tokio::test]
    async fn a_body_naming_another_lease_is_refused() {
        // G1: the signature covers lease 7; the body asks for lease 9.
        let handler = FunctionGrpc::new(two_leases());
        let mut req = Request::new(InvokeRequest {
            lease_id: 9,
            nonce: vec![4; 16],
            body: Vec::new(),
            timeout_ms: 1_000,
        });
        req.extensions_mut().insert(VerifiedTenant {
            account: [9; 32],
            lease_id: 7,
        });
        let err = handler.invoke(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }
}
