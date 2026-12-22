//! The storage protocol over real TLS connections: what a tenant's client sees.

// `tonic::Status` is an external type; boxing it here would buy nothing.
#![allow(clippy::result_large_err)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use agent_core::identity::{Ed25519IdentityManager, IdentityManager};
use agent_storage::merkle::{self, Hash, LEAF_BYTES};
use agent_storage::server::{serve, tls_config, MAX_CONNECTIONS_PER_TENANT};
use agent_storage::service::{Service, Timeouts};
use agent_storage::storagev1::storage_node_service_client::StorageNodeServiceClient;
use agent_storage::storagev1::{
    get_blob_response, put_blob_request, ChallengeBlobRequest, DeleteBlobRequest, GetBlobRequest,
    PutBlobHeader, PutBlobRequest,
};
use agent_storage::store::{Limits, Store};
use agent_storage::MAX_BLOB_BYTES;
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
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
    };
    let store = Store::open(dir.path(), limits).unwrap();
    let keys: HashSet<_> = tenants.iter().map(|t| t.public_key()).collect();
    let config = tls_config(Arc::new(identity), public_key, keys).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let service = Service::new(store, streams, timeouts);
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

async fn connect(
    node: &Node,
    client: Option<ClientIdentity>,
) -> Result<StorageNodeServiceClient<Channel>, tonic::transport::Error> {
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
    let channel = Endpoint::from_shared(format!("http://{}", node.address))
        .unwrap()
        .connect_with_connector(Connector {
            config: Arc::new(config),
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
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(second.leaf, bytes[LEAF_BYTES..]);
}
