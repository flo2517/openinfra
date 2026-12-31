//! The storage protocol over real TLS connections: what a tenant's client sees.

// `tonic::Status` is an external type; boxing it here would buy nothing.
#![allow(clippy::result_large_err)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::composite::{CompositeKeyPair, ParamSet};
use agent_core::identity::{Ed25519IdentityManager, IdentityManager};
use agent_storage::grant;
use agent_storage::lease::{Leases, Replaced, Seen, Signer, REPLACED_KEY_BLOCKS};
use agent_storage::merkle::{self, Hash, LEAF_BYTES};
use agent_storage::server::{serve, tls_config, MAX_CONNECTIONS_PER_TENANT};
use agent_storage::service::{Service, Timeouts, LISTS_PER_WINDOW};
use agent_storage::storagev1::storage_node_service_client::StorageNodeServiceClient;
use agent_storage::storagev1::{
    get_blob_response, put_blob_request, put_granted_blob_request, ChallengeBlobRequest,
    DeleteBlobRequest, GetBlobRequest, GrantedBlob, ListNamedBlobsRequest, PutBlobHeader,
    PutBlobRequest, PutGrantedBlobHeader, PutGrantedBlobRequest, ReadGrant, ReadGrantBody,
    WriteGrant,
};
use agent_storage::store::{Limits, Store};
use agent_storage::write;
use agent_storage::MAX_BLOB_BYTES;
use hyper_util::rt::TokioIo;
use prost::Message;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Status};

/// What the tenant's client does with the node's certificate: accept it only
/// over the expected identity key.
#[derive(Debug)]
struct PinnedNode {
    spki_key: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedNode {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, certificate) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| rustls::Error::General("bad certificate".into()))?;
        if certificate.public_key().subject_public_key.data.as_ref() == self.spki_key {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("unexpected node key".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Clone)]
struct Connector {
    config: Arc<ClientConfig>,
    dials: Arc<AtomicUsize>,
}

impl tower_service::Service<Uri> for Connector {
    type Response = TokioIo<TlsStream<TcpStream>>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let config = Arc::clone(&self.config);
        self.dials.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            let address = uri.authority().expect("authority").to_string();
            let tcp = TcpStream::connect(address).await?;
            let tls = tokio_rustls::TlsConnector::from(config)
                .connect(ServerName::try_from("node").expect("name"), tcp)
                .await?;
            Ok(TokioIo::new(tls))
        })
    }
}

struct Tenant {
    key: KeyPair,
}

impl Tenant {
    fn new() -> Self {
        Self {
            key: KeyPair::generate_for(&PKCS_ED25519).unwrap(),
        }
    }

    fn public_key(&self) -> [u8; 32] {
        self.key.public_key_raw().try_into().unwrap()
    }
}

struct Node {
    address: String,
    public_key: [u8; 32],
    _dir: tempfile::TempDir,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn node(tenants: &[&Tenant], streams: usize, timeouts: Timeouts) -> Node {
    node_with_grant_keys(tenants, HashMap::new(), streams, timeouts, None).await
}

/// The chain of a test node: the provider of each running lease, or that it
/// cannot be read.
#[derive(Default)]
struct Chain {
    running: Mutex<HashMap<u64, [u8; 32]>>,
    down: AtomicBool,
    /// The recorded end of every lease, and the finalized height.
    end: AtomicU64,
    finalized: AtomicU64,
    /// The present key of an account that has rotated.
    rotated: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    /// The keys such an account rotated away from, and when.
    replaced: Mutex<HashMap<[u8; 32], Vec<Replaced>>>,
    /// The consumer of every lease.
    consumer: Mutex<[u8; 32]>,
}

impl Chain {
    fn signer(&self, account: &[u8; 32]) -> Signer {
        Signer {
            key: *self.rotated.lock().unwrap().get(account).unwrap_or(account),
            retired: false,
            replaced: self
                .replaced
                .lock()
                .unwrap()
                .get(account)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// `account` rotates to `to` at the block `at`.
    fn rotate(&self, account: [u8; 32], to: [u8; 32], at: u64) {
        let outgoing = self.signer(&account).key;
        self.replaced
            .lock()
            .unwrap()
            .entry(account)
            .or_default()
            .insert(0, Replaced { key: outgoing, at });
        self.rotated.lock().unwrap().insert(account, to);
    }
}

#[tonic::async_trait]
impl Leases for Chain {
    async fn running_provider(
        &self,
        genesis: &[u8; 32],
        id: u64,
    ) -> Result<Option<[u8; 32]>, String> {
        if self.down.load(Ordering::Relaxed) {
            return Err("down".to_string());
        }
        // The test grants are of this chain.
        if genesis != &[9; 32] {
            return Ok(None);
        }
        Ok(self.running.lock().unwrap().get(&id).copied())
    }

    async fn observed_lease(&self, genesis: &[u8; 32], id: u64) -> Result<Option<Seen>, String> {
        if self.down.load(Ordering::Relaxed) {
            return Err("down".to_string());
        }
        if genesis != &[9; 32] {
            return Ok(None);
        }
        let end = self.end.load(Ordering::Relaxed);
        let provider = self.running.lock().unwrap().get(&id).copied();
        let provider_key = provider.map(|p| self.signer(&p).key);
        let consumer = *self.consumer.lock().unwrap();
        Ok(Some(Seen {
            lease: provider.map(|p| (p, end)),
            provider_key,
            consumer: provider.map(|_| (consumer, self.signer(&consumer))),
            finalized: self.finalized.load(Ordering::Relaxed),
        }))
    }

    async fn finalized_height(&self) -> Result<u64, String> {
        Ok(self.finalized.load(Ordering::Relaxed))
    }

    async fn identity_of(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, String> {
        if self.down.load(Ordering::Relaxed) {
            return Err("down".to_string());
        }
        let rotated = self.rotated.lock().unwrap();
        Ok(rotated
            .iter()
            .find(|(_, present)| *present == key)
            .map(|(account, _)| *account))
    }

    async fn signs_for_itself(&self, key: &[u8; 32]) -> Result<bool, String> {
        if self.down.load(Ordering::Relaxed) {
            return Err("down".to_string());
        }
        let replaced = self.replaced.lock().unwrap();
        Ok(!self.rotated.lock().unwrap().contains_key(key)
            && !replaced.values().flatten().any(|past| past.key == *key))
    }
}

/// Lets what the node knows of the chain grow old.
async fn forget() {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(7)).await;
    tokio::time::resume();
}

/// Every connection of a test comes from one address: no bound on how often.
fn reader_timeouts() -> Timeouts {
    Timeouts {
        reader_window: Duration::ZERO,
        ..Timeouts::default()
    }
}

/// A chain on which the reader runs the lease the test grants name.
fn running(reader: &Tenant) -> Arc<Chain> {
    let chain = Chain::default();
    chain.running.lock().unwrap().insert(1, reader.public_key());
    Arc::new(chain)
}

async fn node_with_grant_keys(
    tenants: &[&Tenant],
    grant_keys: HashMap<[u8; 32], [u8; 32]>,
    streams: usize,
    timeouts: Timeouts,
    chain: Option<Arc<Chain>>,
) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let identity = Ed25519IdentityManager::generate(dir.path().join("identity")).unwrap();
    let public_key: [u8; 32] = hex::decode(identity.get_public_key().await.unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let limits = Limits {
        quota_bytes: 64 * LEAF_BYTES as u64,
        min_blob_bytes: 1,
        max_blob_bytes: MAX_BLOB_BYTES,
        tenants: tenants
            .iter()
            .map(|t| (t.public_key(), 32 * LEAF_BYTES as u64))
            .collect::<HashMap<_, _>>(),
        grant_keys,
    };
    // A node that reads no chain serves no grant, but the handshake of one
    // that lists a grant key is left open here, to see what it then answers.
    let readers = chain.is_some() || !limits.grant_keys.is_empty();
    let store = Store::open(dir.path(), limits).unwrap();
    let keys: HashSet<_> = tenants.iter().map(|t| t.public_key()).collect();
    let config = tls_config(Arc::new(identity), public_key, keys, readers).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let mut service = Service::new(store, streams, timeouts).writing_as(public_key);
    if let Some(chain) = chain {
        service = service.with_leases(chain);
    }
    let server = tokio::spawn(async move {
        serve(listener, config, service).await.unwrap();
    });
    Node {
        address,
        public_key,
        _dir: dir,
        server,
    }
}

type ClientIdentity = (CertificateDer<'static>, PrivateKeyDer<'static>);

fn identity(key: &KeyPair) -> ClientIdentity {
    let certificate = CertificateParams::new(vec!["tenant".to_string()])
        .unwrap()
        .self_signed(key)
        .unwrap();
    (
        certificate.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// The committed certificate and key of a curve ADR-048 forbids, which live
/// in `testdata/`, outside the code the curve check scans.
fn forbidden_curve_identity() -> ClientIdentity {
    let cert = include_bytes!("../../agent-cli/testdata/ecdsa-p256-server.crt");
    let key = include_bytes!("../../agent-cli/testdata/ecdsa-p256-server.key");
    (
        rustls_pemfile::certs(&mut &cert[..])
            .next()
            .unwrap()
            .unwrap(),
        rustls_pemfile::private_key(&mut &key[..]).unwrap().unwrap(),
    )
}

fn tls_client(node: &Node, client: Option<ClientIdentity>) -> Arc<ClientConfig> {
    let provider = Arc::new(agent_tls::openinfra_crypto_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedNode {
            spki_key: node.public_key,
            provider,
        }));
    let mut config = match client {
        Some((certificate, key)) => builder
            .with_client_auth_cert(vec![certificate], key)
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

async fn connect(
    node: &Node,
    client: Option<ClientIdentity>,
) -> Result<StorageNodeServiceClient<Channel>, tonic::transport::Error> {
    connect_counting(node, client, Arc::default()).await
}

/// `dials` counts the connections the channel makes: it reconnects on its own.
async fn connect_counting(
    node: &Node,
    client: Option<ClientIdentity>,
    dials: Arc<AtomicUsize>,
) -> Result<StorageNodeServiceClient<Channel>, tonic::transport::Error> {
    let channel = Endpoint::from_shared(format!("http://{}", node.address))
        .unwrap()
        .connect_with_connector(Connector {
            config: tls_client(node, client),
            dials,
        })
        .await?;
    Ok(StorageNodeServiceClient::new(channel).max_decoding_message_size(4 * LEAF_BYTES))
}

fn blob(size: usize, seed: u8) -> (Vec<u8>, Hash, Vec<Hash>) {
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8 ^ seed).collect();
    let leaves: Vec<Hash> = data.chunks(LEAF_BYTES).map(merkle::leaf_hash).collect();
    let id = merkle::root(&leaves).unwrap();
    (data, id, leaves)
}

fn header(id: Hash, size: usize) -> PutBlobRequest {
    PutBlobRequest {
        part: Some(put_blob_request::Part::Header(PutBlobHeader {
            blob_id: id.to_vec(),
            size_bytes: size as u64,
        })),
    }
}

fn data(bytes: &[u8]) -> PutBlobRequest {
    PutBlobRequest {
        part: Some(put_blob_request::Part::Data(bytes.to_vec())),
    }
}

async fn put(
    client: &mut StorageNodeServiceClient<Channel>,
    bytes: &[u8],
    id: Hash,
) -> Result<(), Status> {
    let mut messages = vec![header(id, bytes.len())];
    messages.extend(bytes.chunks(LEAF_BYTES).map(data));
    client.put_blob(tokio_stream::iter(messages)).await?;
    Ok(())
}

async fn get(
    client: &mut StorageNodeServiceClient<Channel>,
    id: Hash,
) -> Result<(Vec<Hash>, Vec<u8>), Status> {
    let mut stream = client
        .get_blob(GetBlobRequest {
            blob_id: id.to_vec(),
            grant: None,
        })
        .await?
        .into_inner();
    let (mut leaves, mut bytes) = (Vec::new(), Vec::new());
    while let Some(message) = stream.message().await? {
        match message.part.unwrap() {
            get_blob_response::Part::Header(header) => {
                leaves = header
                    .leaf_hashes
                    .iter()
                    .map(|h| h.as_slice().try_into().unwrap())
                    .collect();
            }
            get_blob_response::Part::Leaf(leaf) => bytes.extend(leaf),
        }
    }
    Ok((leaves, bytes))
}

#[tokio::test]
async fn a_tenant_stores_reads_audits_and_deletes_a_blob() {
    let tenant = Tenant::new();
    let node = node(&[&tenant], 4, Timeouts::default()).await;
    let mut client = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, leaves) = blob(3 * LEAF_BYTES + 17, 0);

    put(&mut client, &bytes, id).await.unwrap();
    put(&mut client, &bytes, id).await.unwrap();
    assert_eq!(get(&mut client, id).await.unwrap(), (leaves, bytes));

    let answer = client
        .challenge_blob(ChallengeBlobRequest {
            blob_id: id.to_vec(),
            leaf_index: 3,
            grant: None,
        })
        .await
        .unwrap()
        .into_inner();
    let path: Vec<Hash> = answer
        .path
        .iter()
        .map(|h| h.as_slice().try_into().unwrap())
        .collect();
    assert!(merkle::verify(&id, &answer.leaf, 3, 4, &path));

    let delete = DeleteBlobRequest {
        blob_id: id.to_vec(),
    };
    assert!(
        client
            .delete_blob(delete.clone())
            .await
            .unwrap()
            .into_inner()
            .deleted
    );
    assert!(
        !client
            .delete_blob(delete)
            .await
            .unwrap()
            .into_inner()
            .deleted
    );
    assert_eq!(
        get(&mut client, id).await.unwrap_err().code(),
        Code::NotFound
    );
}

#[tokio::test]
async fn one_listed_tenant_cannot_reach_anothers_blob() {
    let (alice, bob) = (Tenant::new(), Tenant::new());
    let node = node(&[&alice, &bob], 4, Timeouts::default()).await;
    let mut a = connect(&node, Some(identity(&alice.key))).await.unwrap();
    let mut b = connect(&node, Some(identity(&bob.key))).await.unwrap();
    let (bytes, id, _) = blob(1000, 0);
    put(&mut a, &bytes, id).await.unwrap();

    assert_eq!(get(&mut b, id).await.unwrap_err().code(), Code::NotFound);
    let delete = DeleteBlobRequest {
        blob_id: id.to_vec(),
    };
    assert!(!b.delete_blob(delete).await.unwrap().into_inner().deleted);
    assert_eq!(get(&mut a, id).await.unwrap().1, bytes);
}

/// The handshake is the gate. TLS 1.3 lets the client finish before the server
/// has judged its certificate, so the refusal may only show on the first call.
async fn assert_refused(node: &Node, presented: Option<ClientIdentity>) {
    if let Ok(mut client) = connect(node, presented).await {
        let (_, id, _) = blob(1, 0);
        let status = get(&mut client, id).await.unwrap_err();
        assert!(
            matches!(status.code(), Code::Unknown | Code::Unavailable),
            "the node answered an unauthenticated client: {status:?}"
        );
    }
}

#[tokio::test]
async fn only_a_listed_ed25519_tenant_key_gets_past_the_handshake() {
    let tenant = Tenant::new();
    let node = node(&[&tenant], 4, Timeouts::default()).await;
    assert_refused(&node, None).await;
    assert_refused(&node, Some(identity(&Tenant::new().key))).await;
    assert_refused(&node, Some(forbidden_curve_identity())).await;
}

#[tokio::test]
async fn a_bad_upload_is_refused_with_a_named_error() {
    let tenant = Tenant::new();
    let node = node(&[&tenant], 4, Timeouts::default()).await;
    let mut client = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(100, 0);
    let (_, other, _) = blob(100, 1);

    let status = put(&mut client, &bytes, other).await.unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
    for messages in [
        vec![data(&bytes)],
        vec![header(id, 100), header(id, 100)],
        vec![header(id, 101), data(&bytes)],
        vec![header(id, 99), data(&bytes)],
    ] {
        let status = client
            .put_blob(tokio_stream::iter(messages))
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument, "{status:?}");
    }
    let status = client
        .put_blob(tokio_stream::iter(vec![header(
            id,
            MAX_BLOB_BYTES as usize + 1,
        )]))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::ResourceExhausted);
    assert_eq!(
        get(&mut client, id).await.unwrap_err().code(),
        Code::NotFound
    );
}

#[tokio::test]
async fn a_stalled_upload_times_out_and_the_node_refuses_rather_than_queues() {
    let tenant = Tenant::new();
    let timeouts = Timeouts {
        idle: Duration::from_millis(500),
        upload: Duration::from_secs(30),
        download: Duration::from_secs(30),
        ..Timeouts::default()
    };
    let node = node(&[&tenant], 1, timeouts).await;
    let mut client = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (_, id, _) = blob(100, 0);

    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    sender.send(header(id, 100)).await.unwrap();
    let mut stalled_client = client.clone();
    let stalled = tokio::spawn(async move {
        stalled_client
            .put_blob(tokio_stream::wrappers::ReceiverStream::new(receiver))
            .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let busy = get(&mut client, id).await.unwrap_err();
    assert_eq!(busy.code(), Code::ResourceExhausted);

    let status = stalled.await.unwrap().unwrap_err();
    assert_eq!(status.code(), Code::DeadlineExceeded);
    // The slot is free again.
    assert_eq!(
        get(&mut client, id).await.unwrap_err().code(),
        Code::NotFound
    );
    drop(sender);
}

#[tokio::test]
async fn one_tenant_cannot_open_connections_without_bound() {
    let tenant = Tenant::new();
    let other = Tenant::new();
    let node = node(&[&tenant, &other], 8, Timeouts::default()).await;
    let (_, id, _) = blob(100, 0);

    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS_PER_TENANT {
        let mut client = connect(&node, Some(identity(&tenant.key))).await.unwrap();
        assert_eq!(
            get(&mut client, id).await.unwrap_err().code(),
            Code::NotFound
        );
        held.push(client);
    }
    // One more is closed by the node, at the connection or at its first call.
    if let Ok(mut client) = connect(&node, Some(identity(&tenant.key))).await {
        assert_ne!(
            get(&mut client, id).await.unwrap_err().code(),
            Code::NotFound
        );
    }
    // Another tenant is not affected, and a freed place can be taken again.
    let mut client = connect(&node, Some(identity(&other.key))).await.unwrap();
    assert_eq!(
        get(&mut client, id).await.unwrap_err().code(),
        Code::NotFound
    );
    held.clear();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut client = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    assert_eq!(
        get(&mut client, id).await.unwrap_err().code(),
        Code::NotFound
    );
}

#[tokio::test]
async fn a_download_over_its_time_bound_says_so_and_leaves_can_still_be_fetched() {
    let tenant = Tenant::new();
    let timeouts = Timeouts {
        download: Duration::ZERO,
        ..Timeouts::default()
    };
    let node = node(&[&tenant], 4, timeouts).await;
    let mut client = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(2 * LEAF_BYTES, 0);
    put(&mut client, &bytes, id).await.unwrap();

    assert_eq!(
        get(&mut client, id).await.unwrap_err().code(),
        Code::DeadlineExceeded
    );
    let second = client
        .challenge_blob(ChallengeBlobRequest {
            blob_id: id.to_vec(),
            leaf_index: 1,
            grant: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(second.leaf, bytes[LEAF_BYTES..]);
}

// ADR-068 Amendment 1: a reader that is no tenant, with a grant.

/// A tenant whose storage key is the Ed25519 half of a composite grant key.
fn granting_tenant(byte: u8) -> (Tenant, CompositeKeyPair) {
    let composite = CompositeKeyPair::from_seed(ParamSet::Composite65, &[byte; 64]).unwrap();
    // PKCS#8 of an Ed25519 private key: a fixed header, then the seed.
    let mut der = hex::decode("302e020100300506032b657004220420").unwrap();
    der.extend_from_slice(&[byte; 32]);
    let key = KeyPair::try_from(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))).unwrap();
    let tenant = Tenant { key };
    assert_eq!(tenant.public_key(), composite.public_key()[..32]);
    (tenant, composite)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sign_grant(
    key: &CompositeKeyPair,
    reader: &Tenant,
    not_after: u64,
    blobs: &[(Hash, usize)],
) -> ReadGrant {
    let body = ReadGrantBody {
        genesis_hash: vec![9; 32],
        tenant_key: key.public_key()[..32].to_vec(),
        reader_key: reader.public_key().to_vec(),
        lease_id: 1,
        not_after_unix: not_after,
        blobs: blobs
            .iter()
            .map(|(id, size)| GrantedBlob {
                blob_id: id.to_vec(),
                size_bytes: *size as u64,
            })
            .collect(),
    }
    .encode_to_vec();
    ReadGrant {
        signature: key.sign(grant::CONTEXT, &body).unwrap(),
        public_key: key.public_key(),
        body,
    }
}

async fn read_under(
    client: &mut StorageNodeServiceClient<Channel>,
    id: Hash,
    grant: &ReadGrant,
) -> Result<Vec<u8>, Status> {
    let mut stream = client
        .get_blob(GetBlobRequest {
            blob_id: id.to_vec(),
            grant: Some(grant.clone()),
        })
        .await?
        .into_inner();
    let mut bytes = Vec::new();
    while let Some(message) = stream.message().await? {
        if let Some(get_blob_response::Part::Leaf(leaf)) = message.part {
            bytes.extend(leaf);
        }
    }
    Ok(bytes)
}

async fn challenge_under(
    client: &mut StorageNodeServiceClient<Channel>,
    id: Hash,
    grant: &ReadGrant,
) -> Result<Vec<u8>, Status> {
    let answer = client
        .challenge_blob(ChallengeBlobRequest {
            blob_id: id.to_vec(),
            leaf_index: 0,
            grant: Some(grant.clone()),
        })
        .await?;
    Ok(answer.into_inner().leaf)
}

#[tokio::test]
async fn a_reader_reads_what_it_is_granted_and_nothing_else() {
    let (tenant, key) = granting_tenant(1);
    // A second tenant that the operator lists with no grant key.
    let (other, other_key) = granting_tenant(2);
    let reader = Tenant::new();
    let node = node_with_grant_keys(
        &[&tenant, &other],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        reader_timeouts(),
        Some(running(&reader)),
    )
    .await;
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (granted_bytes, granted, _) = blob(LEAF_BYTES + 5, 0);
    let (withheld_bytes, withheld, _) = blob(100, 7);
    put(&mut owner, &granted_bytes, granted).await.unwrap();
    put(&mut owner, &withheld_bytes, withheld).await.unwrap();
    let mut second = connect(&node, Some(identity(&other.key))).await.unwrap();
    put(&mut second, &withheld_bytes, withheld).await.unwrap();

    let size = granted_bytes.len();
    let good = sign_grant(&key, &reader, unix_now() + 600, &[(granted, size)]);
    let mut client = connect(&node, Some(identity(&reader.key))).await.unwrap();
    assert_eq!(
        read_under(&mut client, granted, &good).await.unwrap(),
        granted_bytes
    );
    assert_eq!(
        challenge_under(&mut client, granted, &good).await.unwrap(),
        granted_bytes[..LEAF_BYTES]
    );

    let denied = [
        ("outside the grant", withheld, good.clone()),
        (
            "expired",
            granted,
            sign_grant(&key, &reader, unix_now(), &[(granted, size)]),
        ),
        (
            "another reader's",
            granted,
            sign_grant(&key, &tenant, unix_now() + 600, &[(granted, size)]),
        ),
        (
            "of a tenant with no grant key",
            withheld,
            sign_grant(&other_key, &reader, unix_now() + 600, &[(withheld, 100)]),
        ),
    ];
    // Each on a connection of its own: a forged grant ends the one it came on.
    drop(client);
    for (what, id, grant) in &denied {
        for get in [true, false] {
            let mut fresh = connect(&node, Some(identity(&reader.key))).await.unwrap();
            let outcome = if get {
                read_under(&mut fresh, *id, grant).await
            } else {
                challenge_under(&mut fresh, *id, grant).await
            };
            assert_eq!(
                outcome.unwrap_err().code(),
                Code::PermissionDenied,
                "{what}"
            );
        }
    }
    // The connections just dropped give up their places.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut client = connect(&node, Some(identity(&reader.key))).await.unwrap();

    // Without a grant the reader is nobody, and a grant never writes.
    assert_eq!(
        get(&mut client, granted).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(
        put(&mut client, &withheld_bytes, withheld)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let delete = DeleteBlobRequest {
        blob_id: granted.to_vec(),
    };
    assert_eq!(
        client.delete_blob(delete).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(get(&mut owner, granted).await.unwrap().1, granted_bytes);
}

#[tokio::test]
async fn a_grant_is_served_up_to_four_times_what_it_names() {
    let (tenant, key) = granting_tenant(3);
    let reader = Tenant::new();
    let node = node_with_grant_keys(
        &[&tenant],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        reader_timeouts(),
        Some(running(&reader)),
    )
    .await;
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(1000, 0);
    put(&mut owner, &bytes, id).await.unwrap();

    let grant = sign_grant(&key, &reader, unix_now() + 600, &[(id, 1000)]);
    let mut client = connect(&node, Some(identity(&reader.key))).await.unwrap();
    for _ in 0..4 {
        read_under(&mut client, id, &grant).await.unwrap();
    }
    for outcome in [
        read_under(&mut client, id, &grant).await,
        challenge_under(&mut client, id, &grant).await,
    ] {
        assert_eq!(outcome.unwrap_err().code(), Code::ResourceExhausted);
    }
    // A new connection does not start the count again.
    let mut again = connect(&node, Some(identity(&reader.key))).await.unwrap();
    assert_eq!(
        read_under(&mut again, id, &grant).await.unwrap_err().code(),
        Code::ResourceExhausted
    );
    // The tenant's own reads are not counted.
    for _ in 0..6 {
        get(&mut owner, id).await.unwrap();
    }
}

/// Reads until the node closes the connection, for at most `within`.
async fn closed_within(tls: &mut TlsStream<TcpStream>, within: Duration) -> bool {
    let mut buffer = [0; 1024];
    tokio::time::timeout(within, async {
        while matches!(tls.read(&mut buffer).await, Ok(read) if read > 0) {}
    })
    .await
    .is_ok()
}

async fn raw(node: &Node, key: &KeyPair) -> TlsStream<TcpStream> {
    let tcp = TcpStream::connect(&node.address).await.unwrap();
    tokio_rustls::TlsConnector::from(tls_client(node, Some(identity(key))))
        .connect(ServerName::try_from("node").unwrap(), tcp)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_reader_connection_that_shows_no_grant_is_closed_or_gives_way() {
    let (tenant, key) = granting_tenant(4);
    let reader = Tenant::new();
    let timeouts = Timeouts {
        reader_grace: Duration::from_secs(2),
        ..reader_timeouts()
    };
    let node = node_with_grant_keys(
        &[&tenant],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        timeouts,
        Some(running(&reader)),
    )
    .await;

    // A silent reader is closed; a silent tenant is not.
    let mut silent = raw(&node, &reader.key).await;
    let mut owner_link = raw(&node, &tenant.key).await;
    assert!(closed_within(&mut silent, Duration::from_secs(10)).await);
    assert!(!closed_within(&mut owner_link, Duration::from_secs(1)).await);

    // Two connections for one reader key: a third takes the place of the
    // first, which has shown nothing, and not of the second.
    let mut first = raw(&node, &reader.key).await;
    let mut second = raw(&node, &reader.key).await;
    let _third = raw(&node, &reader.key).await;
    assert!(closed_within(&mut first, Duration::from_millis(500)).await);
    assert!(!closed_within(&mut second, Duration::from_millis(100)).await);
    drop((first, second, _third));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Once it has shown a grant, a connection stays past the grace.
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(100, 0);
    put(&mut owner, &bytes, id).await.unwrap();
    let grant = sign_grant(&key, &reader, unix_now() + 600, &[(id, 100)]);
    let dials = Arc::new(AtomicUsize::new(0));
    let mut client = connect_counting(&node, Some(identity(&reader.key)), Arc::clone(&dials))
        .await
        .unwrap();
    read_under(&mut client, id, &grant).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    read_under(&mut client, id, &grant).await.unwrap();
    assert_eq!(dials.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_forged_grant_ends_the_connection_and_no_other_is_looked_at() {
    let (tenant, key) = granting_tenant(5);
    let reader = Tenant::new();
    let node = node_with_grant_keys(
        &[&tenant],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        reader_timeouts(),
        Some(running(&reader)),
    )
    .await;
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(100, 0);
    put(&mut owner, &bytes, id).await.unwrap();

    let good = sign_grant(&key, &reader, unix_now() + 600, &[(id, 100)]);
    let mut forged = good.clone();
    forged.signature[0] ^= 1;
    let dials = Arc::new(AtomicUsize::new(0));
    let mut client = connect_counting(&node, Some(identity(&reader.key)), Arc::clone(&dials))
        .await
        .unwrap();
    for grant in [&forged, &good] {
        let status = read_under(&mut client, id, grant).await.unwrap_err();
        assert_eq!(status.code(), Code::PermissionDenied);
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // The first call after it may find the old connection gone.
    let _ = read_under(&mut client, id, &good).await;
    read_under(&mut client, id, &good).await.unwrap();
    assert_eq!(dials.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn a_grant_holds_only_while_its_lease_runs_on_the_chain() {
    let (tenant, key) = granting_tenant(6);
    let reader = Tenant::new();
    let elsewhere = Tenant::new();
    let cases = [
        ("the lease runs", Some(running(&reader)), None),
        (
            "the lease is over",
            Some(Arc::default()),
            Some(Code::PermissionDenied),
        ),
        (
            "the lease is another provider's",
            Some(running(&elsewhere)),
            Some(Code::PermissionDenied),
        ),
        (
            "the node reads no chain",
            None,
            Some(Code::PermissionDenied),
        ),
    ];
    for (what, chain, refused) in cases {
        let node = node_with_grant_keys(
            &[&tenant],
            HashMap::from([(tenant.public_key(), key.short_id())]),
            8,
            reader_timeouts(),
            chain,
        )
        .await;
        let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
        let (bytes, id, _) = blob(100, 0);
        put(&mut owner, &bytes, id).await.unwrap();
        let grant = sign_grant(&key, &reader, unix_now() + 600, &[(id, 100)]);
        let mut client = connect(&node, Some(identity(&reader.key))).await.unwrap();
        for outcome in [
            read_under(&mut client, id, &grant).await,
            challenge_under(&mut client, id, &grant).await,
        ] {
            assert_eq!(outcome.err().map(|status| status.code()), refused, "{what}");
        }
        get(&mut owner, id).await.unwrap();
    }
}

#[tokio::test]
async fn a_chain_that_cannot_be_read_refuses_grants_and_the_tenants_own_calls() {
    let (tenant, key) = granting_tenant(6);
    let reader = Tenant::new();
    let chain = running(&reader);
    let node = node_with_grant_keys(
        &[&tenant],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        reader_timeouts(),
        Some(Arc::clone(&chain)),
    )
    .await;
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(100, 0);
    put(&mut owner, &bytes, id).await.unwrap();

    chain.down.store(true, Ordering::Relaxed);
    forget().await;
    let grant = sign_grant(&key, &reader, unix_now() + 600, &[(id, 100)]);
    let mut client = connect(&node, Some(identity(&reader.key))).await.unwrap();
    let status = read_under(&mut client, id, &grant).await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable, "{status}");
    let status = get(&mut owner, id).await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable, "{status}");
}

/// The key `byte` as a customer's: an Ed25519 key to connect with, and the
/// composite that signs grants with it and the ML-DSA key of `grants`.
fn rotated_tenant(byte: u8, grants: u8) -> (Tenant, CompositeKeyPair) {
    let (tenant, _) = granting_tenant(byte);
    let mut seed = [grants; 64];
    seed[..32].copy_from_slice(&[byte; 32]);
    let composite = CompositeKeyPair::from_seed(ParamSet::Composite65, &seed).unwrap();
    assert_eq!(tenant.public_key(), composite.public_key()[..32]);
    let (_, listed) = granting_tenant(grants);
    assert_eq!(composite.public_key()[32..], listed.public_key()[32..]);
    (tenant, composite)
}

async fn code_of<T>(call: impl Future<Output = Result<T, Status>>) -> Option<Code> {
    call.await.err().map(|status| status.code())
}

// ADR-068 Amendment 5, point 2.
#[tokio::test]
async fn a_tenants_own_calls_are_taken_from_the_key_in_force_only() {
    let (tenant, key) = granting_tenant(50);
    let (new, _) = rotated_tenant(51, 50);
    let chain = running(&Tenant::new());
    let node = node_with_grant_keys(
        &[&tenant],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        reader_timeouts(),
        Some(Arc::clone(&chain)),
    )
    .await;
    let mut before = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(20 * LEAF_BYTES, 0);
    put(&mut before, &bytes, id).await.unwrap();
    let mut early = connect(&node, Some(identity(&new.key))).await.unwrap();
    assert_eq!(
        code_of(get(&mut early, id)).await,
        Some(Code::PermissionDenied)
    );

    chain.rotate(tenant.public_key(), new.public_key(), 100);
    forget().await;
    let challenge = |id: Hash| ChallengeBlobRequest {
        blob_id: id.to_vec(),
        leaf_index: 0,
        grant: None,
    };
    let delete = |id: Hash| DeleteBlobRequest {
        blob_id: id.to_vec(),
    };
    let list = || ListNamedBlobsRequest {
        prefix: "observation/1/".into(),
        ..ListNamedBlobsRequest::default()
    };
    // The replaced key, also the listed one: nothing.
    let denied = Some(Code::PermissionDenied);
    assert_eq!(code_of(get(&mut before, id)).await, denied);
    assert_eq!(code_of(put(&mut before, &bytes, id)).await, denied);
    assert_eq!(code_of(before.challenge_blob(challenge(id))).await, denied);
    assert_eq!(code_of(before.list_named_blobs(list())).await, denied);
    assert_eq!(code_of(before.delete_blob(delete(id))).await, denied);

    // The key in force is the same customer: what was stored is there, and
    // counts against the same quota.
    let mut after = connect(&node, Some(identity(&new.key))).await.unwrap();
    assert_eq!(get(&mut after, id).await.unwrap().1, bytes);
    let (more, more_id, _) = blob(20 * LEAF_BYTES, 1);
    assert_eq!(
        code_of(put(&mut after, &more, more_id)).await,
        Some(Code::ResourceExhausted)
    );
    after.challenge_blob(challenge(id)).await.unwrap();
    after.list_named_blobs(list()).await.unwrap();
    after.delete_blob(delete(id)).await.unwrap();
    put(&mut after, &more, more_id).await.unwrap();
}

// ADR-068 Amendment 5, points 3 and 4.
#[tokio::test]
async fn read_grants_follow_the_key_in_force() {
    let (tenant, key) = granting_tenant(52);
    let (_, key_new) = rotated_tenant(53, 52);
    let (_, key_other_half) = rotated_tenant(53, 54);
    let new = key_new.public_key()[..32].try_into().unwrap();
    let reader = Tenant::new();
    let chain = running(&reader);
    *chain.consumer.lock().unwrap() = tenant.public_key();
    chain.finalized.store(100, Ordering::Relaxed);
    let node = node_with_grant_keys(
        &[&tenant],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        reader_timeouts(),
        Some(Arc::clone(&chain)),
    )
    .await;
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let (bytes, id, _) = blob(100, 0);
    put(&mut owner, &bytes, id).await.unwrap();
    let grant_of =
        |key: &CompositeKeyPair| sign_grant(key, &reader, unix_now() + 600, &[(id, 100)]);
    let read = |grant: ReadGrant| {
        let (node, reader) = (&node, &reader);
        async move {
            forget().await;
            let mut client = connect(node, Some(identity(&reader.key))).await.unwrap();
            code_of(read_under(&mut client, id, &grant)).await
        }
    };
    let denied = Some(Code::PermissionDenied);
    assert_eq!(read(grant_of(&key_new)).await, denied);

    chain.rotate(tenant.public_key(), new, 100);
    assert_eq!(read(grant_of(&key_new)).await, None);
    assert_eq!(read(grant_of(&key_other_half)).await, denied);
    assert_eq!(read(grant_of(&key)).await, None);
    // The replaced key's grant holds for its owner's leases only.
    *chain.consumer.lock().unwrap() = [1; 32];
    assert_eq!(read(grant_of(&key)).await, denied);
    assert_eq!(read(grant_of(&key_new)).await, None);
    *chain.consumer.lock().unwrap() = tenant.public_key();

    chain
        .finalized
        .store(100 + REPLACED_KEY_BLOCKS - 1, Ordering::Relaxed);
    assert_eq!(read(grant_of(&key)).await, None);
    chain
        .finalized
        .store(100 + REPLACED_KEY_BLOCKS, Ordering::Relaxed);
    assert_eq!(read(grant_of(&key)).await, denied);
    assert_eq!(read(grant_of(&key_new)).await, None);
}

// ADR-068 Amendment 5, points 1, 4 and 5.
#[tokio::test]
async fn write_grants_follow_the_key_in_force() {
    let (tenant, composite) = granting_tenant(55);
    let (_, composite_new) = rotated_tenant(56, 55);
    let (_, composite_newer) = rotated_tenant(57, 55);
    let (_, composite_other_half) = rotated_tenant(56, 58);
    let agent = Tenant::new();
    let chain = writable(&agent);
    let node = writing_node(&tenant, &composite, Arc::clone(&chain)).await;
    let public_key = node.public_key;
    let grant_of = |key: &CompositeKeyPair| {
        write_grant(
            key,
            public_key,
            agent.public_key(),
            (100 * C, 100 * C, 200_000),
        )
    };
    chain.end.store(100_000, Ordering::Relaxed);
    let mut sequence = 0;
    let mut write = |grant: WriteGrant| {
        sequence += 1;
        let (node, agent) = (&node, &agent);
        async move {
            forget().await;
            let mut client = connect(node, Some(identity(&agent.key))).await.unwrap();
            code_of(put_granted(&mut client, &grant, &batch(sequence), b"x")).await
        }
    };
    let denied = Some(Code::PermissionDenied);
    assert_eq!(write(grant_of(&composite)).await, None);
    assert_eq!(write(grant_of(&composite_new)).await, denied);

    let first = composite_new.public_key()[..32].try_into().unwrap();
    chain.rotate(tenant.public_key(), first, 100);
    assert_eq!(write(grant_of(&composite_new)).await, None);
    assert_eq!(write(grant_of(&composite_other_half)).await, denied);
    assert_eq!(write(grant_of(&composite)).await, None);
    // Another customer's lease: neither key's grant is taken.
    *chain.consumer.lock().unwrap() = [1; 32];
    assert_eq!(write(grant_of(&composite)).await, denied);
    assert_eq!(write(grant_of(&composite_new)).await, denied);
    *chain.consumer.lock().unwrap() = tenant.public_key();

    // A second change does not move the first key's end.
    let second = composite_newer.public_key()[..32].try_into().unwrap();
    chain.rotate(tenant.public_key(), second, 1_000);
    chain
        .finalized
        .store(100 + REPLACED_KEY_BLOCKS - 1, Ordering::Relaxed);
    assert_eq!(write(grant_of(&composite)).await, None);
    assert_eq!(write(grant_of(&composite_new)).await, None);
    assert_eq!(write(grant_of(&composite_newer)).await, None);
    chain
        .finalized
        .store(100 + REPLACED_KEY_BLOCKS, Ordering::Relaxed);
    assert_eq!(write(grant_of(&composite)).await, denied);
    assert_eq!(write(grant_of(&composite_new)).await, None);
    // A node that starts now reads the same from the chain.
    let restarted = writing_node(&tenant, &composite, Arc::clone(&chain)).await;
    let mut client = connect(&restarted, Some(identity(&agent.key)))
        .await
        .unwrap();
    for (key, expected) in [(&composite, denied), (&composite_new, None)] {
        let grant = write_grant(
            key,
            restarted.public_key,
            agent.public_key(),
            (100 * C, 100 * C, 200_000),
        );
        assert_eq!(
            code_of(put_granted(&mut client, &grant, &batch(100), b"x")).await,
            expected
        );
    }

    // The new key lists what the old one's grant wrote.
    let (owner_key, _) = rotated_tenant(57, 55);
    let mut owner = connect(&node, Some(identity(&owner_key.key)))
        .await
        .unwrap();
    forget().await;
    owner
        .list_named_blobs(ListNamedBlobsRequest {
            prefix: "observation/1/".into(),
            ..ListNamedBlobsRequest::default()
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn a_node_that_reads_no_chain_lets_no_unlisted_key_connect() {
    let tenant = Tenant::new();
    let stranger = Tenant::new();
    let node = node(&[&tenant], 4, Timeouts::default()).await;
    let (_, id, _) = blob(100, 0);
    if let Ok(mut client) = connect(&node, Some(identity(&stranger.key))).await {
        let status = get(&mut client, id).await.unwrap_err();
        assert_ne!(status.code(), Code::NotFound);
        assert_ne!(status.code(), Code::PermissionDenied);
    }
}

#[tokio::test]
async fn a_put_is_accepted_when_two_of_three_nodes_hold_it_and_refused_below_that() {
    use agent_storage::client::{
        put_replicated, ClientError, ClientIdentity as Identity, NodeTarget,
    };

    let tenant = Tenant::new();
    let stranger = Tenant::new();
    let holds_a = node(&[&tenant], 4, Timeouts::default()).await;
    let holds_b = node(&[&tenant], 4, Timeouts::default()).await;
    // This node lists only another tenant, so it refuses ours.
    let refuses = node(&[&stranger], 4, Timeouts::default()).await;
    let (certificate, key) = identity(&tenant.key);
    let who = Identity { certificate, key };
    let target = |n: &Node| NodeTarget {
        address: n.address.clone(),
        public_key: n.public_key,
    };
    let (bytes, id, _) = blob(2 * LEAF_BYTES + 5, 3);

    let report = put_replicated(
        &[target(&holds_a), target(&holds_b), target(&refuses)],
        &who,
        &bytes,
    )
    .await
    .unwrap();
    assert_eq!(report.blob_id, id);
    assert_eq!(report.accepted.len(), 2);
    assert_eq!(report.refused.len(), 1);
    let mut client = connect(&holds_a, Some(identity(&tenant.key)))
        .await
        .unwrap();
    assert_eq!(get(&mut client, id).await.unwrap().1, bytes);

    // With one acceptor out of three, the put fails. The copy the node already held stays.
    let error = put_replicated(
        &[target(&holds_a), target(&refuses), target(&refuses)],
        &who,
        &bytes,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ClientError::TooFewAccepted {
            accepted: 1,
            total: 3,
            required: 2
        }
    ));
}

#[tokio::test]
async fn a_node_that_accepts_and_never_answers_is_refused_within_the_timeout() {
    use agent_storage::client::{
        put_replicated_within, ClientError, ClientIdentity as Identity, NodeTarget,
    };

    // A listener that takes every connection and says nothing on it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });

    let tenant = Tenant::new();
    let (certificate, key) = identity(&tenant.key);
    let who = Identity { certificate, key };
    let target = NodeTarget {
        address,
        public_key: [7; 32],
    };
    let (bytes, _, _) = blob(LEAF_BYTES + 1, 5);

    let started = std::time::Instant::now();
    let error = put_replicated_within(&[target], &who, &bytes, Duration::from_millis(300))
        .await
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the call ends at its timeout, not when the node would answer"
    );
    assert!(matches!(
        error,
        ClientError::TooFewAccepted {
            accepted: 0,
            total: 1,
            required: 2
        }
    ));
    silent.abort();
}

#[tokio::test]
async fn a_failed_put_never_removes_a_copy_already_stored() {
    use agent_storage::client::{
        put_replicated, ClientError, ClientIdentity as Identity, NodeTarget,
    };

    let tenant = Tenant::new();
    let stranger = Tenant::new();
    let node_a = node(&[&tenant], 4, Timeouts::default()).await;
    let node_b = node(&[&tenant], 4, Timeouts::default()).await;
    let refuses = node(&[&stranger], 4, Timeouts::default()).await;
    let (certificate, key) = identity(&tenant.key);
    let who = Identity { certificate, key };
    let target = |n: &Node| NodeTarget {
        address: n.address.clone(),
        public_key: n.public_key,
    };
    let (bytes, id, _) = blob(LEAF_BYTES + 9, 6);

    // Stored on A and B.
    put_replicated(
        &[target(&node_a), target(&node_b), target(&refuses)],
        &who,
        &bytes,
    )
    .await
    .unwrap();
    // A retry that reaches only A fails, and must not remove A's copy.
    assert!(matches!(
        put_replicated(
            &[target(&node_a), target(&refuses), target(&refuses)],
            &who,
            &bytes
        )
        .await,
        Err(ClientError::TooFewAccepted { accepted: 1, .. })
    ));
    // A retry that reaches only B fails, and must not remove B's copy.
    assert!(matches!(
        put_replicated(
            &[target(&refuses), target(&node_b), target(&refuses)],
            &who,
            &bytes
        )
        .await,
        Err(ClientError::TooFewAccepted { accepted: 1, .. })
    ));

    let mut on_a = connect(&node_a, Some(identity(&tenant.key))).await.unwrap();
    assert_eq!(get(&mut on_a, id).await.unwrap().1, bytes);
    let mut on_b = connect(&node_b, Some(identity(&tenant.key))).await.unwrap();
    assert_eq!(get(&mut on_b, id).await.unwrap().1, bytes);
}

// ADR-068 Amendment 2: writes under a grant.

fn write_grant(
    composite: &CompositeKeyPair,
    node: [u8; 32],
    agent: [u8; 32],
    (day, total, expiry): (u64, u64, u64),
) -> WriteGrant {
    let mut body = b"OIWG\x01".to_vec();
    body.extend([9; 32]);
    body.extend(1u64.to_le_bytes());
    body.extend(agent);
    body.push(1); // stdout only
    for number in [day, total, expiry] {
        body.extend(number.to_le_bytes());
    }
    body.push(1);
    body.extend(node);
    WriteGrant {
        signature: composite.sign(write::CONTEXT, &body).unwrap(),
        public_key: composite.public_key(),
        body,
    }
}

/// The disk a write of up to 4 KiB takes: its bytes and its two leaf caches.
const C: u64 = 12288;

fn batch(sequence: u64) -> String {
    format!(
        "observation/1/stdout/{}/{sequence:020}.sealed",
        "01".repeat(16)
    )
}

async fn put_granted(
    client: &mut StorageNodeServiceClient<Channel>,
    grant: &WriteGrant,
    name: &str,
    bytes: &[u8],
) -> Result<u64, Status> {
    let id = merkle::root(&[merkle::leaf_hash(bytes)]).unwrap();
    let header = put_granted_blob_request::Part::Header(PutGrantedBlobHeader {
        grant: Some(grant.clone()),
        name: name.to_string(),
        blob_id: id.to_vec(),
        size_bytes: bytes.len() as u64,
    });
    let parts = [header, put_granted_blob_request::Part::Data(bytes.to_vec())];
    let messages = parts.map(|part| PutGrantedBlobRequest { part: Some(part) });
    let answer = client
        .put_granted_blob(tokio_stream::iter(messages))
        .await?;
    Ok(answer.into_inner().accepted_height)
}

async fn writing_node(tenant: &Tenant, composite: &CompositeKeyPair, chain: Arc<Chain>) -> Node {
    let keys = HashMap::from([(tenant.public_key(), composite.short_id())]);
    *chain.consumer.lock().unwrap() = tenant.public_key();
    node_with_grant_keys(&[tenant], keys, 8, reader_timeouts(), Some(chain)).await
}

fn writable(agent: &Tenant) -> Arc<Chain> {
    let chain = running(agent);
    chain.end.store(5_000, Ordering::Relaxed);
    chain.finalized.store(100, Ordering::Relaxed);
    chain
}

#[tokio::test]
async fn an_agent_writes_under_a_grant_and_the_tenant_lists_and_reads_it() {
    let (tenant, composite) = granting_tenant(41);
    let agent = Tenant::new();
    let chain = writable(&agent);
    let node = writing_node(&tenant, &composite, chain.clone()).await;
    let grant = write_grant(
        &composite,
        node.public_key,
        agent.public_key(),
        (100 * C, 100 * C, 9_000),
    );
    let mut writer = connect(&node, Some(identity(&agent.key))).await.unwrap();

    // Far below the minimum of a tenant's own blob.
    assert_eq!(
        put_granted(&mut writer, &grant, &batch(1), b"first")
            .await
            .unwrap(),
        100
    );
    chain.finalized.store(101, Ordering::Relaxed);
    // The same bytes again succeed with the first height; other bytes do not.
    assert_eq!(
        put_granted(&mut writer, &grant, &batch(1), b"first")
            .await
            .unwrap(),
        100
    );
    let status = put_granted(&mut writer, &grant, &batch(1), b"other")
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::AlreadyExists, "{status}");
    put_granted(&mut writer, &grant, &batch(2), b"second")
        .await
        .unwrap();

    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    // Bytes the tenant already holds are not the writer's to name: deleting
    // that name would delete them.
    let (bytes, id, _) = blob(100, 7);
    put(&mut owner, &bytes, id).await.unwrap();
    let status = put_granted(&mut writer, &grant, &batch(3), &bytes)
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::PermissionDenied, "{status}");
    let request = |start_after: &str, limit| ListNamedBlobsRequest {
        prefix: "observation/1/stdout/".to_string(),
        start_after: start_after.to_string(),
        limit,
    };
    let page = owner
        .list_named_blobs(request("", 1))
        .await
        .unwrap()
        .into_inner();
    assert!(page.more);
    assert_eq!(page.finalized_height, 101);
    let first = &page.entries[0];
    assert_eq!(
        (
            first.name.as_str(),
            first.size_bytes,
            first.accepted_height,
            first.held
        ),
        (batch(1).as_str(), 5, 100, true)
    );
    // The tenant reads it as any of its blobs, and may delete it: the name stays.
    let id: Hash = first.blob_id.clone().try_into().unwrap();
    assert_eq!(get(&mut owner, id).await.unwrap().1, b"first");
    owner
        .delete_blob(DeleteBlobRequest {
            blob_id: id.to_vec(),
        })
        .await
        .unwrap();
    let page = owner
        .list_named_blobs(request("", 0))
        .await
        .unwrap()
        .into_inner();
    let held: Vec<bool> = page.entries.iter().map(|entry| entry.held).collect();
    assert_eq!((held, page.more), (vec![false, true], false));
    // The writer is no tenant: it lists and reads nothing.
    let status = writer.list_named_blobs(request("", 0)).await.unwrap_err();
    assert_eq!(status.code(), Code::PermissionDenied, "{status}");
    assert!(get(&mut writer, id).await.is_err());

    for _ in 0..LISTS_PER_WINDOW - 2 {
        owner.list_named_blobs(request("", 0)).await.unwrap();
    }
    let status = owner.list_named_blobs(request("", 0)).await.unwrap_err();
    assert_eq!(status.code(), Code::ResourceExhausted, "{status}");
}

#[tokio::test]
async fn a_granted_write_is_read_back_by_its_tenant_and_by_no_other_tenant() {
    // The granted bytes are stored under the tenant the write grant names: that tenant reads the same
    // bytes with no read grant, and another tenant of the same node reads nothing.
    let (tenant, composite) = granting_tenant(43);
    let other = Tenant::new();
    let agent = Tenant::new();
    let chain = writable(&agent);
    *chain.consumer.lock().unwrap() = tenant.public_key();
    let keys = HashMap::from([(tenant.public_key(), composite.short_id())]);
    let node = node_with_grant_keys(
        &[&tenant, &other],
        keys,
        8,
        reader_timeouts(),
        Some(chain.clone()),
    )
    .await;
    let grant = write_grant(
        &composite,
        node.public_key,
        agent.public_key(),
        (100 * C, 100 * C, 9_000),
    );
    let mut writer = connect(&node, Some(identity(&agent.key))).await.unwrap();
    assert_eq!(
        put_granted(&mut writer, &grant, &batch(1), b"sealed bytes")
            .await
            .unwrap(),
        100
    );
    chain.finalized.store(101, Ordering::Relaxed);

    let id = merkle::root(&[merkle::leaf_hash(b"sealed bytes")]).unwrap();
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    assert_eq!(get(&mut owner, id).await.unwrap().1, b"sealed bytes");

    let mut stranger = connect(&node, Some(identity(&other.key))).await.unwrap();
    match get(&mut stranger, id).await {
        Err(_) => {}
        Ok((_, bytes)) => assert!(
            bytes.is_empty(),
            "another tenant read {} bytes",
            bytes.len()
        ),
    }
}

#[tokio::test]
async fn a_write_grant_holds_only_within_its_terms() {
    let (tenant, composite) = granting_tenant(43);
    let agent = Tenant::new();
    let other = Tenant::new();
    let chain = writable(&agent);
    let node = writing_node(&tenant, &composite, chain.clone()).await;
    let terms = |day, total, expiry| {
        write_grant(
            &composite,
            node.public_key,
            agent.public_key(),
            (day, total, expiry),
        )
    };
    let grant = terms(2 * C - 1, 2 * C, 9_000);
    let mut writer = connect(&node, Some(identity(&agent.key))).await.unwrap();
    let code = |result: Result<u64, Status>| result.unwrap_err().code();

    // Another lease, another stream, or no name of the writer's forms.
    for name in [
        batch(1).replace("observation/1/", "observation/2/"),
        batch(1).replace("/stdout/", "/stderr/"),
        "report".to_string(),
    ] {
        let result = put_granted(&mut writer, &grant, &name, b"x").await;
        assert_eq!(code(result), Code::PermissionDenied, "{name}");
    }
    // Over the day, then over the total on a later day. A write counts what it
    // takes on disk, however few its bytes.
    put_granted(&mut writer, &grant, &batch(1), b"12345678")
        .await
        .unwrap();
    let result = put_granted(&mut writer, &grant, &batch(2), b"123").await;
    assert_eq!(code(result), Code::ResourceExhausted);
    chain.end.store(100_000, Ordering::Relaxed);
    chain.finalized.store(write::DAY_BLOCKS, Ordering::Relaxed);
    // The node reuses a view of the chain for a short time.
    let later = terms(10 * C, 2 * C, 90_000);
    tokio::time::sleep(Duration::from_secs(7)).await;
    put_granted(&mut writer, &later, &batch(2), b"1234567")
        .await
        .unwrap();
    let result = put_granted(&mut writer, &later, &batch(3), b"1").await;
    assert_eq!(code(result), Code::ResourceExhausted);

    // Past the grant's expiry, or past the margin after the lease's end.
    let roomy = |expiry| terms(100 * C, 100 * C, expiry);
    let result = put_granted(&mut writer, &roomy(write::DAY_BLOCKS), &batch(4), b"x").await;
    assert_eq!(code(result), Code::PermissionDenied);
    chain.end.store(
        write::DAY_BLOCKS - write::END_MARGIN_BLOCKS,
        Ordering::Relaxed,
    );
    tokio::time::sleep(Duration::from_secs(7)).await;
    let result = put_granted(&mut writer, &roomy(90_000), &batch(4), b"x").await;
    assert_eq!(code(result), Code::PermissionDenied);
    // A chain that cannot be read: retry later.
    chain.down.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(7)).await;
    let result = put_granted(&mut writer, &roomy(90_000), &batch(4), b"x").await;
    assert_eq!(code(result), Code::Unavailable);

    // The grant is public: another key that holds it writes nothing. The chain
    // says whose key may, so it has to be readable again.
    chain.down.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(7)).await;
    let mut stranger = connect(&node, Some(identity(&other.key))).await.unwrap();
    let result = put_granted(&mut stranger, &roomy(90_000), &batch(5), b"x").await;
    assert_eq!(code(result), Code::PermissionDenied);
}

#[tokio::test]
async fn a_node_takes_a_small_provider_key_statement_and_refuses_a_large_one() {
    let (tenant, composite) = granting_tenant(41);
    let agent = Tenant::new();
    let node = writing_node(&tenant, &composite, writable(&agent)).await;
    let grant = write_grant(
        &composite,
        node.public_key,
        agent.public_key(),
        (100 * C, 100 * C, 9_000),
    );
    let mut writer = connect(&node, Some(identity(&agent.key))).await.unwrap();
    let name = |height: u64| {
        format!(
            "observation/1/provider-key/{height:020}-{}.statement",
            "ab".repeat(32)
        )
    };
    let most = vec![7; write::MAX_STATEMENT_BYTES as usize];
    put_granted(&mut writer, &grant, &name(1), &most)
        .await
        .unwrap();
    let over = [most.as_slice(), b"x"].concat();
    let status = put_granted(&mut writer, &grant, &name(2), &over)
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::PermissionDenied);
    // The writer is honest or not, but the name never stops the node.
    let odd = format!(
        "observation/1/provider-key/0000000000000000000é{}.statement",
        "a".repeat(64)
    );
    let status = put_granted(&mut writer, &grant, &odd, b"x")
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::PermissionDenied);
    put_granted(&mut writer, &grant, &batch(1), b"still served")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_grant_no_listed_tenant_signed_for_this_node_is_refused() {
    let (tenant, composite) = granting_tenant(45);
    let (_, unlisted) = granting_tenant(47);
    let agent = Tenant::new();
    let node = writing_node(&tenant, &composite, writable(&agent)).await;
    let terms = (100 * C, 100 * C, 9_000);
    let good = write_grant(&composite, node.public_key, agent.public_key(), terms);
    let mut altered = good.clone();
    let last = altered.body.len() - 40;
    altered.body[last] ^= 1;
    for grant in [
        write_grant(&composite, [3; 32], agent.public_key(), terms),
        write_grant(&unlisted, node.public_key, agent.public_key(), terms),
        altered,
    ] {
        // A fresh connection each time: a forgery closes the one that sent it.
        let mut writer = connect(&node, Some(identity(&agent.key))).await.unwrap();
        let status = put_granted(&mut writer, &grant, &batch(1), b"x")
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::PermissionDenied, "{status}");
    }
    let mut writer = connect(&node, Some(identity(&agent.key))).await.unwrap();
    put_granted(&mut writer, &good, &batch(1), b"x")
        .await
        .unwrap();
}

#[tokio::test]
async fn an_agent_that_rotated_its_key_writes_with_the_new_one() {
    let (tenant, composite) = granting_tenant(49);
    // The agent's account is not the key it connects with any more.
    let account = [7; 32];
    let old = Tenant::new();
    let new = Tenant::new();
    let chain = writable(&old);
    chain.running.lock().unwrap().insert(1, account);
    chain
        .rotated
        .lock()
        .unwrap()
        .insert(account, new.public_key());
    let node = writing_node(&tenant, &composite, chain.clone()).await;
    let grant = write_grant(
        &composite,
        node.public_key,
        account,
        (100 * C, 100 * C, 9_000),
    );
    let mut writer = connect(&node, Some(identity(&new.key))).await.unwrap();
    put_granted(&mut writer, &grant, &batch(1), b"x")
        .await
        .unwrap();
    let mut stale = connect(&node, Some(identity(&old.key))).await.unwrap();
    let status = put_granted(&mut stale, &grant, &batch(2), b"y")
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::PermissionDenied, "{status}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_name_that_cannot_be_written_down_leaves_no_blob() {
    let (tenant, composite) = granting_tenant(51);
    let agent = Tenant::new();
    let node = writing_node(&tenant, &composite, writable(&agent)).await;
    let grant = write_grant(
        &composite,
        node.public_key,
        agent.public_key(),
        (100 * C, 100 * C, 9_000),
    );
    // A journal that reads as empty and cannot be appended to.
    let books = node
        ._dir
        .path()
        .join("named")
        .join(hex::encode(tenant.public_key()));
    std::fs::create_dir_all(&books).unwrap();
    std::os::unix::fs::symlink("/nonexistent/journal", books.join("1.log")).unwrap();

    let mut writer = connect(&node, Some(identity(&agent.key))).await.unwrap();
    let status = put_granted(&mut writer, &grant, &batch(1), b"lost")
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Unavailable, "{status}");
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();
    let id = merkle::root(&[merkle::leaf_hash(b"lost")]).unwrap();
    assert_eq!(
        get(&mut owner, id).await.unwrap_err().code(),
        Code::NotFound
    );
}

#[tokio::test]
async fn a_busy_node_tells_a_writer_to_try_again_not_that_it_hit_a_limit() {
    let (tenant, composite) = granting_tenant(53);
    let agent = Tenant::new();
    let node = writing_node(&tenant, &composite, writable(&agent)).await;
    let grant = write_grant(
        &composite,
        node.public_key,
        agent.public_key(),
        (100 * C, 100 * C, 9_000),
    );
    let writer = connect(&node, Some(identity(&agent.key))).await.unwrap();
    // Two calls that send nothing hold the writer's places.
    let mut held = Vec::new();
    for _ in 0..2 {
        let (sender, receiver) = tokio::sync::mpsc::channel::<PutGrantedBlobRequest>(1);
        let mut client = writer.clone();
        let call = tokio::spawn(async move {
            client
                .put_granted_blob(tokio_stream::wrappers::ReceiverStream::new(receiver))
                .await
        });
        held.push((sender, call));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut client = writer.clone();
    let status = put_granted(&mut client, &grant, &batch(1), b"x")
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Unavailable, "{status}");
}

/// RH4 against the real node service: the Agent's holder source reads a granted, sealed layer
/// over TLS and opens it. A grant for another reader key is refused, so that read fails.
#[tokio::test]
async fn a_holder_source_reads_a_granted_layer_and_refuses_another_reader() {
    use agent_core::object_seal::{seal_object, ObjectKey};
    use agent_storage::client::{ClientIdentity as ReaderIdentity, NodeTarget};
    use agent_storage::reader::{
        holder_sources, node_transport, HolderPlan, Locator, ReadTimeouts, IMAGE_READ_BUDGET,
    };
    use std::io::Read;

    let (tenant, key) = granting_tenant(4);
    let reader = Tenant::new();
    let node = node_with_grant_keys(
        &[&tenant],
        HashMap::from([(tenant.public_key(), key.short_id())]),
        8,
        reader_timeouts(),
        Some(running(&reader)),
    )
    .await;
    let mut owner = connect(&node, Some(identity(&tenant.key))).await.unwrap();

    // A layer: sealed as the tenant's writer seals it, stored as one blob.
    let plain: Vec<u8> = b"a granted layer, sealed by the tenant".to_vec();
    let object_key = ObjectKey::from_bytes([0x42; 32]);
    let object_id = [0x17u8; 16];
    let sealed = seal_object(&object_key, &object_id, &plain);
    let leaves: Vec<Hash> = sealed.chunks(LEAF_BYTES).map(merkle::leaf_hash).collect();
    let granted = merkle::root(&leaves).unwrap();
    put(&mut owner, &sealed, granted).await.unwrap();
    let size = sealed.len();
    let digest = format!("sha256:{}", "cd".repeat(32));
    let locator = Locator {
        blob: granted,
        key: object_key,
        object_id,
        size: plain.len() as u64,
    };
    let holder_for = |grant: ReadGrant| {
        let (certificate, key) = identity(&reader.key);
        holder_sources(
            vec![HolderPlan {
                transport: node_transport(
                    NodeTarget {
                        address: node.address.clone(),
                        public_key: node.public_key,
                    },
                    ReaderIdentity { certificate, key },
                    grant,
                    Duration::from_secs(10),
                ),
                locators: HashMap::from([(digest.clone(), locator.clone())]),
            }],
            IMAGE_READ_BUDGET,
            ReadTimeouts::default(),
            tokio::runtime::Handle::current(),
        )
        .pop()
        .unwrap()
    };
    let read = |source: agent_core::layer_fetch::SourceRef| {
        let digest = digest.clone();
        tokio::task::spawn_blocking(move || {
            let mut read = source.open(&digest).unwrap().unwrap();
            let mut bytes = Vec::new();
            let result = read.read_to_end(&mut bytes);
            (bytes, result.map_err(|e| e.to_string()))
        })
    };

    let good = sign_grant(&key, &reader, unix_now() + 600, &[(granted, size)]);
    let (bytes, result) = read(holder_for(good)).await.unwrap();
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(bytes, plain);

    // The grant names another reader: the node refuses it, and the read fails.
    let other = Tenant::new();
    let for_other = sign_grant(&key, &other, unix_now() + 600, &[(granted, size)]);
    let (bytes, result) = read(holder_for(for_other)).await.unwrap();
    assert!(result.is_err());
    assert!(bytes.is_empty());
}
