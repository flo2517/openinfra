//! `openinfra.storage.v1.StorageNodeService`. The tenant is the Ed25519 key of
//! the TLS client certificate. Another key can act for a tenant only with a
//! grant that tenant signed for it: a read of named blobs (ADR-068
//! Amendment 1), or a write of a lease's observation objects (Amendment 2).

// `tonic::Status` is the error of every handler's signature, large as it is.
#![allow(clippy::result_large_err)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::books::{BookError, Books, Claim};
use crate::commitments::{RecordError, Records, MAX_COMMITTED_BLOBS};
use crate::grant::{self, Allowances, GrantError, Granted};
use crate::lease::{Gate, LeaseError, Leases};
use crate::limit::{PerKey, Place};
use crate::merkle::{Hash, LEAF_BYTES};
use crate::readers::ReaderState;
use crate::server::Peer;
use crate::storagev1::storage_node_service_server::StorageNodeService;
use crate::storagev1::{
    get_blob_response, put_blob_request, put_granted_blob_request, ChallengeBlobRequest,
    ChallengeBlobResponse, DeleteBlobRequest, DeleteBlobResponse, GetBlobHeader, GetBlobRequest,
    GetBlobResponse, ListNamedBlobsRequest, ListNamedBlobsResponse, NamedBlob, PutBlobRequest,
    PutBlobResponse, PutGrantedBlobRequest, PutGrantedBlobResponse, ReadGrant,
    RecordCommitmentRequest, RecordCommitmentResponse,
};
use crate::store::{Store, StoreError, TenantKey};
use crate::write::{self, WriteError};

/// Time bounds of one call.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// The longest wait for the peer to send or take the next message.
    pub idle: Duration,
    /// The longest a whole upload may take.
    pub upload: Duration,
    /// The longest a whole download may take.
    pub download: Duration,
    /// How long a connection of a key that is no tenant may stay without
    /// presenting a grant that verifies.
    pub reader_grace: Duration,
    /// How long such a connection stays after a grant last got something. No
    /// shorter than `download`, which it must not cut.
    pub reader_idle: Duration,
    /// One source, and one network, get at most as many new reader places in
    /// this time as they may hold at once.
    pub reader_window: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30),
            upload: Duration::from_secs(15 * 60),
            download: Duration::from_secs(15 * 60),
            reader_grace: Duration::from_secs(5),
            reader_idle: Duration::from_secs(16 * 60),
            reader_window: Duration::from_secs(4),
        }
    }
}

/// Calls one reader has at once.
const MAX_CALLS_PER_READER: usize = 2;
/// The most names of one page of a listing.
pub const MAX_LIST: u32 = 1000;
/// Listings a tenant key gets in [`LIST_WINDOW`].
pub const LISTS_PER_WINDOW: usize = 10;
const LIST_WINDOW: Duration = Duration::from_secs(60);

/// The places of one call, held until it ends.
struct Permit {
    _node: OwnedSemaphorePermit,
    _caller: Place<TenantKey>,
    _readers: Option<OwnedSemaphorePermit>,
}

/// Whose blob a read is for, and the grant that allows it if the caller is not
/// its tenant.
struct Read {
    tenant: TenantKey,
    granted: Option<Granted>,
    /// The state of the connection, if it is a reader's.
    reader: Option<Arc<ReaderState>>,
    permit: Permit,
}

type Listings = HashMap<TenantKey, VecDeque<tokio::time::Instant>>;

#[derive(Debug, Clone)]
pub struct Service {
    store: Arc<Store>,
    streams: Arc<Semaphore>,
    tenant_streams: Arc<PerKey<TenantKey>>,
    /// Calls made under a grant take half the node's at most.
    reader_streams: Arc<Semaphore>,
    calls_of_reader: Arc<PerKey<TenantKey>>,
    /// One commitment list at a time for a tenant: each reads all its blobs.
    recording: Arc<PerKey<TenantKey>>,
    allowances: Arc<Allowances>,
    /// The lease of every grant is checked here.
    leases: Arc<Gate>,
    /// The names written under write grants.
    books: Arc<Books>,
    /// The node's own account, which a write grant has to name.
    account: Option<[u8; 32]>,
    /// When each tenant key last listed its names.
    listed: Arc<Mutex<Listings>>,
    timeouts: Timeouts,
    /// Set on a node that answers storage challenges.
    commitments: Option<Arc<Records>>,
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
            books: Arc::new(Books::new(Arc::clone(&store))),
            account: None,
            listed: Arc::default(),
            store,
            streams: Arc::new(Semaphore::new(max_streams)),
            tenant_streams: PerKey::new(per_tenant),
            reader_streams: Arc::new(Semaphore::new((max_streams / 2).max(1))),
            calls_of_reader: PerKey::new(MAX_CALLS_PER_READER),
            recording: PerKey::new(1),
            allowances: Arc::default(),
            leases: Arc::default(),
            timeouts,
            commitments: None,
        }
    }

    /// Serves read grants, checking each one's lease with `leases`. Without
    /// this the node serves no grant.
    pub fn with_leases(mut self, leases: Arc<dyn Leases>) -> Self {
        let listed = self.store.tenants().copied().collect();
        self.leases = Arc::new(Gate::new(leases, listed));
        self
    }

    /// Takes the writes of a grant that names `account`, the provider account
    /// this node runs under. Without this, or without [`Service::with_leases`],
    /// the node takes none.
    pub fn writing_as(mut self, account: [u8; 32]) -> Self {
        self.account = Some(account);
        self
    }

    /// Takes the blob lists of storage commitments (ADR-080).
    pub fn with_commitments(mut self, records: Arc<Records>) -> Self {
        self.commitments = Some(records);
        self
    }

    pub(crate) fn tenants(&self) -> HashSet<TenantKey> {
        self.store.tenants().copied().collect()
    }

    pub(crate) fn timeouts(&self) -> Timeouts {
        self.timeouts
    }

    /// The listed account a call is made for. A node that reads the chain
    /// takes the key in force for a listed account, and no replaced key
    /// (ADR-068 Amendment 5); one that does not takes the listed keys.
    async fn tenant(&self, peer: Option<Peer>) -> Result<TenantKey, Status> {
        let denied = || Status::permission_denied("no listed tenant key was presented");
        let peer = peer.ok_or_else(denied)?;
        if !self.leases.reads_chain() {
            return Some(peer.key)
                .filter(|key| self.store.allows(key))
                .ok_or_else(denied);
        }
        // A connection that was refused has no other call looked at.
        if peer.reader.as_ref().is_some_and(|state| state.is_refused()) {
            return Err(Status::permission_denied("the connection is closing"));
        }
        // A key the node does not list has at most as many calls waiting on the
        // chain as a reader has at once.
        let _waiting = match &peer.reader {
            Some(_) => Some(
                self.calls_of_reader
                    .take(peer.key)
                    .ok_or_else(|| Status::resource_exhausted("too many calls at once"))?,
            ),
            None => None,
        };
        let account = self
            .leases
            .account_of(&peer.key)
            .await
            .map_err(keys_unreadable)?;
        match account {
            Some(account) => {
                if let Some(state) = &peer.reader {
                    state.granted();
                }
                Ok(account)
            }
            // The connection stays: the key may act for an account a moment
            // later, and one that shows nothing is closed in any case.
            None => Err(denied()),
        }
    }

    /// Whose a read grant is (ADR-068 Amendment 5): the listed account that
    /// its signer is the key in force for, or, for a key replaced a short time
    /// ago, that account if it is the consumer of the grant's lease. A grant
    /// that was honestly signed and is stale does not end the connection.
    async fn granted_by(&self, presented: &grant::Presented) -> Result<Granted, Status> {
        let in_force = self
            .leases
            .account_of(&presented.signer)
            .await
            .map_err(keys_unreadable)?;
        if let Some(granted) = in_force.and_then(|account| presented.of(&account)) {
            return Ok(granted);
        }
        let seen = self
            .leases
            .observe(&presented.genesis(), presented.lease())
            .await
            .map_err(lease_refusal)?;
        seen.and_then(|seen| {
            let (consumer, signer) = seen.consumer?;
            signer
                .still_takes(&presented.signer, seen.finalized)
                .then(|| presented.of(&consumer))
                .flatten()
        })
        .ok_or_else(|| Status::permission_denied(GrantError::UnknownKey.to_string()))
    }

    /// Who may read `blob`: its tenant, or the holder of a grant for it whose
    /// lease runs.
    async fn reader(
        &self,
        peer: Option<Peer>,
        grant: Option<&ReadGrant>,
        blob: &Hash,
    ) -> Result<Read, Status> {
        let Some(grant) = grant else {
            let tenant = self.tenant(peer).await?;
            return Ok(Read {
                tenant,
                granted: None,
                reader: None,
                permit: self.permit(tenant)?,
            });
        };
        let peer = peer.ok_or_else(|| Status::permission_denied("no client key was presented"))?;
        // A connection that forged a grant has no other looked at.
        if peer.reader.as_ref().is_some_and(|state| state.is_refused()) {
            return Err(Status::permission_denied("the connection is closing"));
        }
        let presented = grant::check(grant, &peer.key, blob, self.store.grant_keys(), now())
            .map_err(|error| {
                if let Some(state) = peer.reader.as_ref().filter(|_| error.is_forged()) {
                    state.refuse();
                }
                refusal(error)
            })?;
        let busy = || Status::resource_exhausted("the node is serving too many calls");
        // Taken before the chain is asked, which bounds the reads of one caller.
        let permit = Permit {
            _caller: self.calls_of_reader.take(peer.key).ok_or_else(busy)?,
            _readers: Some(
                Arc::clone(&self.reader_streams)
                    .try_acquire_owned()
                    .map_err(|_| busy())?,
            ),
            _node: Arc::clone(&self.streams)
                .try_acquire_owned()
                .map_err(|_| busy())?,
        };
        self.leases
            .check(&presented.genesis(), presented.lease(), &peer.key)
            .await
            .map_err(lease_refusal)?;
        let granted = self.granted_by(&presented).await?;
        Ok(Read {
            tenant: granted.tenant,
            granted: Some(granted),
            reader: peer.reader.clone(),
            permit,
        })
    }

    /// Counts what is about to be served against the grant, if there is one.
    fn charge(&self, read: &Read, bytes: u64) -> Result<(), Status> {
        let Some(granted) = &read.granted else {
            return Ok(());
        };
        self.allowances
            .charge(granted, bytes, now())
            .map_err(refusal)?;
        if let Some(state) = &read.reader {
            state.granted();
        }
        Ok(())
    }

    fn permit(&self, tenant: TenantKey) -> Result<Permit, Status> {
        let busy = || Status::resource_exhausted("the node is serving too many calls");
        Ok(Permit {
            _caller: self.tenant_streams.take(tenant).ok_or_else(busy)?,
            _readers: None,
            _node: Arc::clone(&self.streams)
                .try_acquire_owned()
                .map_err(|_| busy())?,
        })
    }

    async fn message<T>(&self, stream: &mut Streaming<T>) -> Result<Option<T>, Status> {
        tokio::time::timeout(self.timeouts.idle, stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("the upload stalled"))?
    }

    async fn next(
        &self,
        stream: &mut Streaming<PutBlobRequest>,
    ) -> Result<Option<put_blob_request::Part>, Status> {
        match self.message(stream).await? {
            None => Ok(None),
            Some(message) => message
                .part
                .map(Some)
                .ok_or_else(|| Status::invalid_argument("a message carries no part")),
        }
    }

    /// One write under a grant: the grant, then the lease on the chain, then
    /// the limits, then the bytes. The name is written down before the writer
    /// is told it is held.
    async fn receive_granted(
        &self,
        peer: &Peer,
        mut stream: Streaming<PutGrantedBlobRequest>,
    ) -> Result<PutGrantedBlobResponse, Status> {
        let part = |message: Option<PutGrantedBlobRequest>| match message {
            None => Ok(None),
            Some(message) => message
                .part
                .map(Some)
                .ok_or_else(|| Status::invalid_argument("a message carries no part")),
        };
        let Some(put_granted_blob_request::Part::Header(header)) =
            part(self.message(&mut stream).await?)?
        else {
            return Err(Status::invalid_argument(
                "the first message must be the header",
            ));
        };
        let account = self
            .account
            .ok_or_else(|| Status::permission_denied("this node takes no write grant"))?;
        let grant = header
            .grant
            .as_ref()
            .ok_or_else(|| Status::permission_denied("no write grant was presented"))?;
        let forged = |error: &WriteError| {
            if let Some(state) = peer.reader.as_ref().filter(|_| error.is_forged()) {
                state.refuse();
            }
        };
        let presented =
            write::check(grant, &account, self.store.grant_keys()).map_err(|error| {
                forged(&error);
                Status::permission_denied(error.to_string())
            })?;
        let terms = &presented.terms;
        write::check_name(terms, &header.name)
            .and_then(|()| write::check_size(&header.name, header.size_bytes))
            .map_err(|error| Status::permission_denied(error.to_string()))?;
        let id = hash(&header.blob_id)?;
        let seen = self
            .leases
            .observe(&terms.genesis, terms.lease)
            .await
            .map_err(write_lease_refusal)?
            .ok_or_else(|| Status::permission_denied("the grant is of another chain"))?;
        let end = match seen.lease {
            Some((provider, end)) if provider == terms.agent => end,
            _ => {
                return Err(Status::permission_denied(
                    "the lease of the grant is not one of its agent",
                ))
            }
        };
        // The agent's present key, so that a rotation does not stop its logs.
        if seen.provider_key != Some(peer.key) {
            forged(&WriteError::OtherWriter);
            return Err(Status::permission_denied(
                WriteError::OtherWriter.to_string(),
            ));
        }
        // Whose grant it is: the lease's consumer, never a name the grant
        // gives (ADR-068 Amendment 5). Its key in force signed, or one it
        // replaced a short time ago.
        let terms = seen
            .consumer
            .as_ref()
            .filter(|(account, signer)| signer.takes(account, &presented.signer, seen.finalized))
            .and_then(|(account, _)| presented.terms_of(account))
            .ok_or_else(|| Status::permission_denied(WriteError::UnknownKey.to_string()))?;
        let until = terms
            .expiry_height
            .min(end.saturating_add(write::END_MARGIN_BLOCKS));
        if seen.finalized >= until {
            return Err(Status::permission_denied("the write grant has expired"));
        }
        // An honest writer: its connection is kept.
        if let Some(state) = &peer.reader {
            state.granted();
        }
        let held = match self.store.size(&terms.tenant, &id).await {
            Ok(_) => true,
            Err(StoreError::NotFound) => false,
            Err(error) => return Err(status(error)),
        };
        let books = Arc::clone(&self.books);
        let (name, size) = (header.name.clone(), header.size_bytes);
        let limits = (terms.max_day_bytes, terms.max_total_bytes);
        let claim = blocking(move || {
            books.claim(
                terms.tenant,
                terms.lease,
                &name,
                id,
                size,
                seen.finalized,
                held,
                limits,
            )
        })
        .await?;
        // The bytes are taken even for a name already held, which restores a
        // copy that was lost.
        let mut upload = self
            .store
            .begin_granted_put(terms.tenant, id, size)
            .await
            .map_err(status)?;
        while let Some(next) = part(self.message(&mut stream).await?)? {
            let put_granted_blob_request::Part::Data(data) = next else {
                return Err(Status::invalid_argument("a second header"));
            };
            if data.len() > LEAF_BYTES {
                return Err(Status::invalid_argument("a data message is above 1 MiB"));
            }
            upload.write(&data).await.map_err(status)?;
        }
        // The name is on disk before the bytes are a blob, so that the node
        // holds no granted bytes without a name.
        upload.seal().await.map_err(status)?;
        let accepted_height = match claim {
            Claim::Known(height) => height,
            Claim::New(place) => {
                let height = place.height();
                blocking(move || place.record()).await?;
                height
            }
        };
        upload.commit().await.map_err(status)?;
        Ok(PutGrantedBlobResponse {
            blob_id: header.blob_id,
            size_bytes: size,
            accepted_height,
        })
    }

    /// Counts a listing of `tenant`, or refuses it.
    fn count_listing(&self, tenant: TenantKey) -> Result<(), Status> {
        let now = tokio::time::Instant::now();
        let mut listed = self
            .listed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Only listed tenants get here, which bounds the map.
        let times = listed.entry(tenant).or_default();
        while times.front().is_some_and(|at| now - *at >= LIST_WINDOW) {
            times.pop_front();
        }
        if times.len() >= LISTS_PER_WINDOW {
            return Err(Status::resource_exhausted("too many listings"));
        }
        times.push_back(now);
        Ok(())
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

/// Unix seconds by this node's clock; a clock before 1970 reads as the end of
/// time, so that every grant has expired.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |since| since.as_secs())
}

fn refusal(error: GrantError) -> Status {
    let message = error.to_string();
    match error {
        GrantError::Exhausted | GrantError::TooMany => Status::resource_exhausted(message),
        _ => Status::permission_denied(message),
    }
}

/// The connection of a call. Taken from the request before anything is
/// awaited, as a request with its stream cannot be held across it.
fn peer_of<T>(request: &Request<T>) -> Option<Peer> {
    request.extensions().get::<Peer>().cloned()
}

fn keys_unreadable(_: LeaseError) -> Status {
    Status::unavailable("the account of this key cannot be read on the chain")
}

fn lease_refusal(error: LeaseError) -> Status {
    match error {
        LeaseError::NoChain => {
            Status::permission_denied("this node reads no chain: it serves no read grant")
        }
        LeaseError::Unreadable => {
            Status::unavailable("the lease of the grant cannot be read on the chain")
        }
        LeaseError::NotRunning => {
            Status::permission_denied("the lease of the grant does not run for this key")
        }
    }
}

fn write_lease_refusal(error: LeaseError) -> Status {
    match error {
        LeaseError::NoChain => {
            Status::permission_denied("this node reads no chain: it takes no write grant")
        }
        LeaseError::Unreadable => {
            Status::unavailable("the lease of the grant cannot be read on the chain")
        }
        LeaseError::NotRunning => {
            Status::permission_denied("the lease of the grant does not run for this key")
        }
    }
}

fn book_refusal(error: BookError) -> Status {
    let message = error.to_string();
    match error {
        BookError::Conflict => Status::already_exists(message),
        BookError::Busy => Status::unavailable(message),
        BookError::DayLimit | BookError::TotalLimit => Status::resource_exhausted(message),
        BookError::Foreign => Status::permission_denied(message),
        BookError::Store(source) => status(source),
        BookError::Damaged => {
            tracing::warn!("a journal of named blobs is damaged");
            Status::internal(message)
        }
        BookError::Io(source) => {
            tracing::warn!(error = %source, "a journal of named blobs failed");
            Status::unavailable(message)
        }
    }
}

/// Runs `work`, which reads or syncs a journal, off the async threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, BookError> + Send + 'static,
) -> Result<T, Status> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Status::internal("a journal task stopped"))?
        .map_err(book_refusal)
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
        StoreError::TooLarge { .. }
        | StoreError::TenantQuota
        | StoreError::NodeQuota
        | StoreError::TooManyNames => Status::resource_exhausted(message),
        StoreError::NotFound => Status::not_found(message),
        StoreError::Committed => Status::failed_precondition(message),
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
        let tenant = self.tenant(peer_of(&request)).await?;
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
        let id = hash(&request.get_ref().blob_id)?;
        let read = self
            .reader(peer_of(&request), request.get_ref().grant.as_ref(), &id)
            .await?;
        let mut blob = self
            .store
            .open_blob(&read.tenant, &id)
            .await
            .map_err(status)?;
        self.charge(&read, blob.size)?;
        let permit = read.permit;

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
        let id = hash(&request.get_ref().blob_id)?;
        let read = self
            .reader(peer_of(&request), request.get_ref().grant.as_ref(), &id)
            .await?;
        let index = request.get_ref().leaf_index;
        // Charged before the leaf is read, so that a spent grant reads nothing.
        if read.granted.is_some() {
            let size = self.store.size(&read.tenant, &id).await.map_err(status)?;
            let leaf = size
                .saturating_sub(index.saturating_mul(LEAF_BYTES as u64))
                .min(LEAF_BYTES as u64);
            self.charge(&read, leaf.max(1))?;
        }
        let (leaf, path) = self
            .store
            .challenge(&read.tenant, &id, index)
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
        let tenant = self.tenant(peer_of(&request)).await?;
        let _permit = self.permit(tenant)?;
        let id = hash(&request.into_inner().blob_id)?;
        let deleted = self.store.delete(&tenant, &id).map_err(status)?;
        Ok(Response::new(DeleteBlobResponse { deleted }))
    }

    async fn put_granted_blob(
        &self,
        request: Request<Streaming<PutGrantedBlobRequest>>,
    ) -> Result<Response<PutGrantedBlobResponse>, Status> {
        let peer = request
            .extensions()
            .get::<Peer>()
            .cloned()
            .ok_or_else(|| Status::permission_denied("no client key was presented"))?;
        // A connection that forged a grant has no other looked at.
        if peer.reader.as_ref().is_some_and(|state| state.is_refused()) {
            return Err(Status::permission_denied("the connection is closing"));
        }
        // Taken before anything is read or verified. A busy node is
        // `UNAVAILABLE` here, so that for a writer `RESOURCE_EXHAUSTED` always
        // means a limit or a quota, which trying again at once cannot pass.
        let busy = || Status::unavailable("the node is serving too many calls");
        let _permit = Permit {
            _caller: self.calls_of_reader.take(peer.key).ok_or_else(busy)?,
            _readers: Some(
                Arc::clone(&self.reader_streams)
                    .try_acquire_owned()
                    .map_err(|_| busy())?,
            ),
            _node: Arc::clone(&self.streams)
                .try_acquire_owned()
                .map_err(|_| busy())?,
        };
        tokio::time::timeout(
            self.timeouts.upload,
            self.receive_granted(&peer, request.into_inner()),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("the upload took too long"))?
        .map(Response::new)
    }

    async fn record_commitment(
        &self,
        request: Request<RecordCommitmentRequest>,
    ) -> Result<Response<RecordCommitmentResponse>, Status> {
        let tenant = self.tenant(peer_of(&request)).await?;
        let _permit = self.permit(tenant)?;
        let records = self
            .commitments
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("this node answers no storage challenge"))?;
        let _alone = self
            .recording
            .take(tenant)
            .ok_or_else(|| Status::resource_exhausted("a list is being recorded already"))?;
        let ids = request.into_inner().blob_ids;
        if ids.len() > MAX_COMMITTED_BLOBS {
            return Err(Status::invalid_argument(RecordError::BlobList.to_string()));
        }
        let blobs = ids
            .iter()
            .map(|id| hash(id))
            .collect::<Result<Vec<_>, _>>()?;
        let commitment =
            tokio::time::timeout(self.timeouts.upload, records.record(&tenant, &blobs))
                .await
                .map_err(|_| Status::deadline_exceeded("reading the blobs took too long"))?
                .map_err(|error| match error {
                    RecordError::Store(error) => status(error),
                    RecordError::BlobList => Status::invalid_argument(error.to_string()),
                    error => {
                        tracing::warn!(%error, "could not record a commitment list");
                        Status::internal("the list could not be recorded")
                    }
                })?;
        Ok(Response::new(RecordCommitmentResponse {
            root_hash: commitment.root.to_vec(),
            leaf_count: commitment.leaves,
        }))
    }

    async fn list_named_blobs(
        &self,
        request: Request<ListNamedBlobsRequest>,
    ) -> Result<Response<ListNamedBlobsResponse>, Status> {
        let tenant = self.tenant(peer_of(&request)).await?;
        let _permit = self.permit(tenant)?;
        self.count_listing(tenant)?;
        let ListNamedBlobsRequest {
            prefix,
            start_after,
            limit,
        } = request.into_inner();
        if limit > MAX_LIST {
            return Err(Status::invalid_argument("a page holds at most 1000 names"));
        }
        let limit = if limit == 0 { MAX_LIST } else { limit } as usize;
        let lease = write::lease_of(&prefix)
            .map(|(lease, _)| lease)
            .ok_or_else(|| {
                Status::invalid_argument("the prefix must start with observation/<lease>/")
            })?;
        let books = Arc::clone(&self.books);
        let (names, more) =
            blocking(move || books.list(tenant, lease, &prefix, &start_after, limit)).await?;
        let mut entries = Vec::with_capacity(names.len());
        for (name, entry) in names {
            let held = match self.store.size(&tenant, &entry.blob_id).await {
                Ok(_) => true,
                Err(StoreError::NotFound) => false,
                Err(error) => return Err(status(error)),
            };
            entries.push(NamedBlob {
                name,
                blob_id: entry.blob_id.to_vec(),
                size_bytes: entry.size,
                accepted_height: entry.height,
                held,
            });
        }
        Ok(Response::new(ListNamedBlobsResponse {
            entries,
            more,
            finalized_height: self.leases.finalized_height().await,
        }))
    }
}
