//! `openinfra.storage.v1.StorageNodeService`. The tenant is the Ed25519 key of
//! the TLS client certificate; no request can name another.

// `tonic::Status` is the error of every handler's signature, large as it is.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::limit::{PerKey, Place};
use crate::merkle::{Hash, LEAF_BYTES};
use crate::server::ed25519_key;
use crate::storagev1::storage_node_service_server::StorageNodeService;
use crate::storagev1::{
    get_blob_response, put_blob_request, ChallengeBlobRequest, ChallengeBlobResponse,
    DeleteBlobRequest, DeleteBlobResponse, GetBlobHeader, GetBlobRequest, GetBlobResponse,
    PutBlobRequest, PutBlobResponse,
};
use crate::store::{Store, StoreError, TenantKey};

/// Time bounds of one call.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// The longest wait for the peer to send or take the next message.
    pub idle: Duration,
    /// The longest a whole upload may take.
    pub upload: Duration,
    /// The longest a whole download may take.
    pub download: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30),
            upload: Duration::from_secs(15 * 60),
            download: Duration::from_secs(15 * 60),
        }
    }
}

/// The places of one call, held until it ends.
struct Permit {
    _node: OwnedSemaphorePermit,
    _tenant: Place<TenantKey>,
}

#[derive(Debug, Clone)]
pub struct Service {
    store: Arc<Store>,
    streams: Arc<Semaphore>,
    tenant_streams: Arc<PerKey<TenantKey>>,
    timeouts: Timeouts,
}

impl Service {
    /// `max_streams` calls are served at once; more are refused, not queued.
    /// With several tenants, one gets at most half of them.
    pub fn new(store: Arc<Store>, max_streams: usize, timeouts: Timeouts) -> Self {
        let per_tenant = if store.tenant_count() > 1 {
            (max_streams / 2).max(1)
        } else {
            max_streams
        };
        Self {
            store,
            streams: Arc::new(Semaphore::new(max_streams)),
            tenant_streams: PerKey::new(per_tenant),
            timeouts,
        }
    }

    fn tenant<T>(&self, request: &Request<T>) -> Result<TenantKey, Status> {
        request
            .peer_certs()
            .and_then(|certs| certs.first().and_then(|cert| ed25519_key(cert.as_ref())))
            .filter(|key| self.store.allows(key))
            .ok_or_else(|| Status::permission_denied("no listed tenant key was presented"))
    }

    fn permit(&self, tenant: TenantKey) -> Result<Permit, Status> {
        let busy = || Status::resource_exhausted("the node is serving too many calls");
        Ok(Permit {
            _tenant: self.tenant_streams.take(tenant).ok_or_else(busy)?,
            _node: Arc::clone(&self.streams)
                .try_acquire_owned()
                .map_err(|_| busy())?,
        })
    }

    async fn next(
        &self,
        stream: &mut Streaming<PutBlobRequest>,
    ) -> Result<Option<put_blob_request::Part>, Status> {
        let message = tokio::time::timeout(self.timeouts.idle, stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("the upload stalled"))??;
        match message {
            None => Ok(None),
            Some(message) => message
                .part
                .map(Some)
                .ok_or_else(|| Status::invalid_argument("a message carries no part")),
        }
    }

    async fn receive(
        &self,
        tenant: TenantKey,
        mut stream: Streaming<PutBlobRequest>,
    ) -> Result<PutBlobResponse, Status> {
        let Some(put_blob_request::Part::Header(header)) = self.next(&mut stream).await? else {
            return Err(Status::invalid_argument(
                "the first message must be the header",
            ));
        };
        let id = hash(&header.blob_id)?;
        let mut upload = self
            .store
            .begin_put(tenant, id, header.size_bytes)
            .await
            .map_err(status)?;
        while let Some(part) = self.next(&mut stream).await? {
            let put_blob_request::Part::Data(data) = part else {
                return Err(Status::invalid_argument("a second header"));
            };
            if data.len() > LEAF_BYTES {
                return Err(Status::invalid_argument("a data message is above 1 MiB"));
            }
            upload.write(&data).await.map_err(status)?;
        }
        upload.commit().await.map_err(status)?;
        Ok(PutBlobResponse {
            blob_id: header.blob_id,
            size_bytes: header.size_bytes,
        })
    }
}

fn hash(bytes: &[u8]) -> Result<Hash, Status> {
    bytes
        .try_into()
        .map_err(|_| Status::invalid_argument("blob_id must be 32 bytes"))
}

/// The status of a store failure. An input/output error keeps its detail in
/// the node's log: it can name local paths.
fn status(error: StoreError) -> Status {
    let message = error.to_string();
    match error {
        StoreError::UnknownTenant => Status::permission_denied(message),
        StoreError::EmptyBlob
        | StoreError::TooSmall { .. }
        | StoreError::SizeMismatch
        | StoreError::DigestMismatch => Status::invalid_argument(message),
        StoreError::TooLarge { .. } | StoreError::TenantQuota | StoreError::NodeQuota => {
            Status::resource_exhausted(message)
        }
        StoreError::NotFound => Status::not_found(message),
        StoreError::NoSuchLeaf => Status::out_of_range(message),
        StoreError::Corrupt => Status::data_loss(message),
        StoreError::Io(source) => {
            tracing::warn!(error = %source, "storage input/output failed");
            Status::internal(message)
        }
    }
}

#[tonic::async_trait]
impl StorageNodeService for Service {
    async fn put_blob(
        &self,
        request: Request<Streaming<PutBlobRequest>>,
    ) -> Result<Response<PutBlobResponse>, Status> {
        let tenant = self.tenant(&request)?;
        let _permit = self.permit(tenant)?;
        tokio::time::timeout(
            self.timeouts.upload,
            self.receive(tenant, request.into_inner()),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("the upload took too long"))?
        .map(Response::new)
    }

    type GetBlobStream = ReceiverStream<Result<GetBlobResponse, Status>>;

    async fn get_blob(
        &self,
        request: Request<GetBlobRequest>,
    ) -> Result<Response<Self::GetBlobStream>, Status> {
        let tenant = self.tenant(&request)?;
        let permit = self.permit(tenant)?;
        let id = hash(&request.into_inner().blob_id)?;
        let mut blob = self.store.open_blob(&tenant, &id).await.map_err(status)?;

        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        let idle = self.timeouts.idle;
        let deadline = tokio::time::Instant::now() + self.timeouts.download;
        tokio::spawn(async move {
            let _permit = permit;
            let header = get_blob_response::Part::Header(GetBlobHeader {
                size_bytes: blob.size,
                leaf_hashes: blob.leaves.iter().map(|leaf| leaf.to_vec()).collect(),
            });
            let message = Ok(GetBlobResponse { part: Some(header) });
            if sender.send_timeout(message, idle).await.is_err() {
                return;
            }
            for index in 0..blob.leaves.len() as u64 {
                let message = blob
                    .read_leaf(index)
                    .await
                    .map(|leaf| GetBlobResponse {
                        part: Some(get_blob_response::Part::Leaf(leaf)),
                    })
                    .map_err(status);
                let failed = message.is_err();
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !left.is_zero() && sender.send_timeout(message, idle.min(left)).await.is_ok() {
                    if failed {
                        return;
                    }
                    continue;
                }
                // Say why the stream stops short: the client can fetch the
                // rest leaf by leaf.
                if tokio::time::Instant::now() >= deadline {
                    let status = Status::deadline_exceeded("the download took too long");
                    let _ = sender.send_timeout(Err(status), idle).await;
                }
                return;
            }
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn challenge_blob(
        &self,
        request: Request<ChallengeBlobRequest>,
    ) -> Result<Response<ChallengeBlobResponse>, Status> {
        let tenant = self.tenant(&request)?;
        let _permit = self.permit(tenant)?;
        let request = request.into_inner();
        let (leaf, path) = self
            .store
            .challenge(&tenant, &hash(&request.blob_id)?, request.leaf_index)
            .await
            .map_err(status)?;
        Ok(Response::new(ChallengeBlobResponse {
            leaf,
            path: path.iter().map(|node| node.to_vec()).collect(),
        }))
    }

    async fn delete_blob(
        &self,
        request: Request<DeleteBlobRequest>,
    ) -> Result<Response<DeleteBlobResponse>, Status> {
        let tenant = self.tenant(&request)?;
        let _permit = self.permit(tenant)?;
        let id = hash(&request.into_inner().blob_id)?;
        let deleted = self.store.delete(&tenant, &id).map_err(status)?;
        Ok(Response::new(DeleteBlobResponse { deleted }))
    }
}
