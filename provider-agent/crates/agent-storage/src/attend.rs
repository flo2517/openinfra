//! ADR-080 §5: the node answers a round's challenge. It dials each validator of
//! its committee at the validator's service address and sends the proofs down
//! that connection, so no port is opened on the node and no address of it is
//! recorded anywhere.
//!
//! The address was written by someone else: it is looked up once, refused if it
//! resolves to anything that is not public, and the address checked is the one
//! dialled. TLS proves the validator holds the key of its certificate, and the
//! statement it signs with its current key says that key is its own.
//!
//! Nothing calls this yet: the duty of a round comes from the chain.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::identity::Ed25519IdentityManager;
use agent_core::lease_endpoint_record::is_public;
use ed25519_dalek::{Signature, VerifyingKey};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::SingleCertAndKey;
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};
use tokio_rustls::client::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::Code;

use crate::answers::{self, Kept};
use crate::challenge::{
    answer_statement, challenge_statement, deadline, tls_statement, Challenge, Commitment, Sums,
};
use crate::merkle::Hash;
use crate::server::node_certificate;
use crate::storagev1::storage_challenge_service_client::StorageChallengeServiceClient;
use crate::storagev1::{
    attend_request::Part, AnswerSignature, AttendHello, AttendRequest, ChallengeAnswer,
    CommitmentStep, StorageChallenge,
};
use crate::store::{Store, StoreError, TenantKey};

/// How long after it starts a node keeps trying to reach a validator.
pub const CONNECT_WITHIN: Duration = Duration::from_secs(60);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(16);
/// Holds the commitments of a full node.
const MAX_MESSAGE: usize = 64 << 10;
/// A validator's TLS statement is at most a day ahead (ADR-080 §5).
const STATEMENT_AHEAD: u64 = 24 * 60 * 60;
/// How far the two clocks may differ.
const CLOCK_SKEW: u64 = 5 * 60;

/// What the node holds for one tenant under the commitment it accepted.
pub struct Held {
    /// The tenant's account id.
    pub tenant: Hash,
    /// The key its blobs are stored under.
    pub owner: TenantKey,
    pub sums: Sums,
}

/// One round in which the node is challenged, as the chain says.
pub struct Duty {
    pub genesis: Hash,
    pub round: u64,
    /// The round's seed.
    pub seed: Hash,
    /// The node's account id.
    pub node: Hash,
    /// The commitments in force, ordered by tenant account id.
    pub held: Vec<Held>,
}

/// A validator of the node's committee, as the chain says.
#[derive(Clone, Debug)]
pub struct Validator {
    pub account: Hash,
    /// The account's current key.
    pub key: [u8; 32],
    /// Its public service address, `host:port`.
    pub address: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AttendError {
    /// Trying again would not change it.
    #[error("{0}")]
    Refused(String),
    /// The validator was not reached or did not behave; the node tries again.
    #[error("{0}")]
    Unreached(String),
}

fn unreached(what: impl std::fmt::Display) -> AttendError {
    AttendError::Unreached(what.to_string())
}

/// What answers challenges for one node.
pub struct Responder {
    identity: Arc<Ed25519IdentityManager>,
    /// The node's current key, which its identity signs with.
    public_key: [u8; 32],
    store: Arc<Store>,
    /// Only for a test network.
    allow_private_addresses: bool,
    /// Where the answered challenges are recorded, for a dispute.
    answers: Option<answers::Answers>,
}

impl Responder {
    pub fn new(
        identity: Arc<Ed25519IdentityManager>,
        public_key: [u8; 32],
        store: Arc<Store>,
        allow_private_addresses: bool,
    ) -> Self {
        Self {
            identity,
            public_key,
            store,
            allow_private_addresses,
            answers: None,
        }
    }

    /// Records each challenge answered, and the answer, under `dir`, in
    /// `max_bytes` at most.
    #[must_use]
    pub fn keeping(mut self, dir: PathBuf, max_bytes: u64) -> Self {
        self.answers = Some(answers::Answers::new(dir, max_bytes));
        self
    }

    /// Answers one validator: one connection at a time, with a growing wait
    /// between tries, until it has the answer or the time to connect is over.
    pub async fn attend(&self, duty: &Duty, validator: &Validator) -> Result<(), AttendError> {
        let started = Instant::now();
        let commitments: Vec<Commitment> = duty
            .held
            .iter()
            .map(|held| held.sums.commitment())
            .collect();
        let samples = Challenge {
            genesis: duty.genesis,
            seed: duty.seed,
            node: duty.node,
            validator: validator.account,
            nonce: [0; 32],
        }
        // The count does not depend on the nonce.
        .samples(&commitments)
        .ok_or_else(|| AttendError::Refused("nothing is committed".into()))?;
        let budget = DIAL_TIMEOUT + deadline(samples.len());
        let mut wait = FIRST_WAIT;
        loop {
            let last = match timeout(budget, self.once(duty, &commitments, validator)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(refused @ AttendError::Refused(_))) => return Err(refused),
                Ok(Err(last)) => last,
                Err(_) => unreached("the validator took too long"),
            };
            if started.elapsed() + wait >= CONNECT_WITHIN {
                return Err(last);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(LONGEST_WAIT);
        }
    }

    /// Answers every validator of the committee at once.
    pub async fn attend_round(
        self: &Arc<Self>,
        duty: Arc<Duty>,
        committee: Vec<Validator>,
    ) -> Vec<Result<(), AttendError>> {
        let tasks: Vec<_> = committee
            .into_iter()
            .map(|validator| {
                let (node, duty) = (Arc::clone(self), Arc::clone(&duty));
                tokio::spawn(async move { node.attend(&duty, &validator).await })
            })
            .collect();
        let mut out = Vec::with_capacity(tasks.len());
        for task in tasks {
            out.push(task.await.unwrap_or_else(|error| Err(unreached(error))));
        }
        out
    }

    /// One connection.
    async fn once(
        &self,
        duty: &Duty,
        commitments: &[Commitment],
        validator: &Validator,
    ) -> Result<(), AttendError> {
        let (stream, tls_key) = timeout(DIAL_TIMEOUT, self.dial(&validator.address))
            .await
            .map_err(|_| unreached("the validator did not answer in time"))??;
        let mut client = StorageChallengeServiceClient::new(channel(stream).await?)
            .max_decoding_message_size(MAX_MESSAGE);

        let (requests, outgoing) = mpsc::channel(4);
        let hello = Part::Hello(AttendHello { round: duty.round });
        send(&requests, hello).await?;
        let mut responses = client
            .attend(ReceiverStream::new(outgoing))
            .await
            .map_err(status_error)?
            .into_inner();
        let message = responses
            .message()
            .await
            .map_err(status_error)?
            .and_then(|response| response.challenge)
            .ok_or_else(|| unreached("no challenge"))?;
        let (challenge, statement) = read_challenge(duty, validator, &tls_key, &message)?;
        check_commitments(duty, &message)?;

        let samples = challenge
            .samples(commitments)
            .ok_or_else(|| AttendError::Refused("nothing is committed".into()))?;
        let answers = self.prove(duty, &samples).await?;
        let mut leaves = Sha256::new();
        for answer in &answers {
            leaves.update(&answer.leaf);
        }
        let leaves: Hash = leaves.finalize().into();
        let signed = answer_statement(&statement, &message.signature, &leaves);
        let signature = self.identity.sign_tls(&signed).to_vec();
        // Recorded before anything is sent: a validator that cuts the answer
        // short must not leave the node with nothing to show. An answer is
        // worth more than its record: a failed write does not hold it back.
        if let Some(kept) = &self.answers {
            let sent: Vec<u8> = answers
                .iter()
                .flat_map(prost::Message::encode_length_delimited_to_vec)
                .collect();
            let record = answers::Answer {
                round: duty.round,
                validator: validator.account,
                challenge: &statement,
                validator_signature: &message.signature,
                leaves,
                node_signature: &signature,
                sent: &sent,
            };
            match kept.keep(&record) {
                Ok(Kept::Yes { removed: 0 }) => {}
                Ok(Kept::Yes { removed }) => tracing::info!(
                    removed,
                    "the storage answer records are at storage.answers_max_bytes: \
                     the oldest leaves made room"
                ),
                Ok(Kept::NoRoom) => tracing::warn!(
                    "a storage answer is larger than a validator's share of \
                     storage.answers_max_bytes: its leaves were not kept"
                ),
                Ok(Kept::TooMany) => {
                    return Err(AttendError::Refused(
                        "too many different challenges in one round".into(),
                    ))
                }
                Err(error) => {
                    tracing::warn!(%error, "the storage answer was not recorded in full for a dispute");
                }
            }
        }
        for answer in answers {
            send(&requests, Part::Answer(answer)).await?;
        }
        send(&requests, Part::Signature(AnswerSignature { signature })).await?;
        drop(requests);
        // The stream ends well only for an answer the validator takes.
        match responses.message().await {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(unreached("an unexpected message")),
            Err(status) => Err(status_error(status)),
        }
    }

    /// The proofs of the samples, in their order.
    async fn prove(
        &self,
        duty: &Duty,
        samples: &[(usize, u64)],
    ) -> Result<Vec<ChallengeAnswer>, AttendError> {
        let mut answers = Vec::with_capacity(samples.len());
        for &(commitment, leaf) in samples {
            let held = &duty.held[commitment];
            let place = held
                .sums
                .locate(leaf)
                .ok_or_else(|| AttendError::Refused("a sample past the commitment".into()))?;
            let entry = held.sums.entries()[place.blob];
            let (leaf, path) = self
                .store
                .challenge_sample(&held.owner, &entry.blob_id, &entry.root, place.local)
                .await
                .map_err(lost)?;
            answers.push(ChallengeAnswer {
                leaf,
                blob_path: path.iter().map(|hash| hash.to_vec()).collect(),
                blob_leaves: entry.leaves,
                path: place
                    .path
                    .iter()
                    .map(|step| CommitmentStep {
                        hash: step.hash.to_vec(),
                        leaves: step.leaves,
                        left: step.left,
                    })
                    .collect(),
            });
        }
        Ok(answers)
    }

    /// Connects to `address` and returns the stream with the key the other side
    /// proved it holds.
    async fn dial(&self, address: &str) -> Result<(TlsStream<TcpStream>, Hash), AttendError> {
        let resolved: Vec<SocketAddr> = tokio::net::lookup_host(address)
            .await
            .map_err(unreached)?
            .collect();
        if !self.allow_private_addresses
            && resolved
                .iter()
                .any(|address| !is_public(&address.to_string()))
        {
            return Err(unreached("the address is not public"));
        }
        let mut last = unreached("the address resolves to nothing");
        for address in resolved {
            match TcpStream::connect(address).await {
                Ok(tcp) => return self.secure(tcp).await,
                Err(error) => last = unreached(error),
            }
        }
        Err(last)
    }

    async fn secure(&self, tcp: TcpStream) -> Result<(TlsStream<TcpStream>, Hash), AttendError> {
        let certified = node_certificate(Arc::clone(&self.identity), self.public_key)
            .map_err(|error| AttendError::Refused(error.to_string()))?;
        let provider = Arc::new(agent_tls::openinfra_crypto_provider());
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(unreached)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyValidator { provider }))
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        config.alpn_protocols = vec![b"h2".to_vec()];
        let name = ServerName::try_from("validator").map_err(unreached)?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(unreached)?;
        let key = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(ed25519_key)
            .ok_or_else(|| unreached("no Ed25519 certificate"))?;
        Ok((stream, key))
    }
}

/// A blob the commitment names and the disk no longer gives.
fn lost(error: StoreError) -> AttendError {
    match error {
        StoreError::NotFound | StoreError::Corrupt => {
            AttendError::Refused(format!("a committed blob is lost: {error}"))
        }
        other => unreached(other),
    }
}

/// What a validator says goes to the node's log: cut, and with nothing but
/// printable ASCII.
fn said(message: &str) -> String {
    message
        .chars()
        .flat_map(char::escape_default)
        .take(200)
        .collect()
}

fn status_error(status: tonic::Status) -> AttendError {
    match status.code() {
        // The validator judged the answer.
        Code::InvalidArgument => AttendError::Refused(said(status.message())),
        _ => unreached(said(status.message())),
    }
}

async fn send(requests: &mpsc::Sender<AttendRequest>, part: Part) -> Result<(), AttendError> {
    requests
        .send(AttendRequest { part: Some(part) })
        .await
        .map_err(|_| unreached("the validator closed the stream"))
}

/// Hands out one stream already open, once: a channel over it is never dialled
/// again.
struct Once(Option<TokioIo<TlsStream<TcpStream>>>);

impl tower_service::Service<Uri> for Once {
    type Response = TokioIo<TlsStream<TcpStream>>;
    type Error = std::io::Error;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        std::future::ready(
            self.0
                .take()
                .ok_or_else(|| std::io::Error::other("already used")),
        )
    }
}

async fn channel(stream: TlsStream<TcpStream>) -> Result<Channel, AttendError> {
    Endpoint::from_static("http://validator")
        .connect_with_connector(Once(Some(TokioIo::new(stream))))
        .await
        .map_err(unreached)
}

/// Checks what a validator signed, and returns the challenge with the bytes of
/// its statement.
fn read_challenge(
    duty: &Duty,
    validator: &Validator,
    tls_key: &Hash,
    message: &StorageChallenge,
) -> Result<(Challenge, Vec<u8>), AttendError> {
    let tls = message
        .tls
        .as_ref()
        .ok_or_else(|| unreached("no TLS statement"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(unreached)?
        .as_secs();
    if tls.expires_unix <= now.saturating_sub(CLOCK_SKEW)
        || tls.expires_unix > now.saturating_add(STATEMENT_AHEAD + CLOCK_SKEW)
    {
        return Err(unreached("the TLS statement is out of date"));
    }
    let statement = tls_statement(&duty.genesis, &validator.account, tls_key, tls.expires_unix);
    if !signed_by(&validator.key, &statement, &tls.signature) {
        return Err(unreached("this is not the validator's TLS key"));
    }
    if message.round != duty.round {
        return Err(unreached("a challenge of another round"));
    }
    let challenge = Challenge {
        genesis: duty.genesis,
        seed: duty.seed,
        node: duty.node,
        validator: validator.account,
        nonce: message
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| unreached("a bad nonce"))?,
    };
    let statement = challenge_statement(&challenge, duty.round, message.time_unix);
    if !signed_by(&validator.key, &statement, &message.signature) {
        return Err(unreached("the challenge is not signed by the validator"));
    }
    Ok((challenge, statement))
}

/// The validator samples what the node reads from the chain, or nothing is sent.
fn check_commitments(duty: &Duty, message: &StorageChallenge) -> Result<(), AttendError> {
    let same = message.commitments.len() == duty.held.len()
        && duty.held.iter().zip(&message.commitments).all(|(held, c)| {
            let commitment = held.sums.commitment();
            c.tenant == held.tenant
                && c.root_hash == commitment.root
                && c.leaf_count == commitment.leaves
        });
    if same {
        Ok(())
    } else {
        Err(AttendError::Refused(
            "the validator sampled other commitments".into(),
        ))
    }
}

fn signed_by(key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::from_bytes(key),
        Signature::from_slice(signature),
    ) else {
        return false;
    };
    key.verify_strict(message, &signature).is_ok()
}

/// The key of a certificate over an Ed25519 key (ADR-048).
fn ed25519_key(certificate: &CertificateDer<'_>) -> Option<Hash> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref()).ok()?;
    let public = parsed.public_key();
    if public.algorithm.algorithm != x509_parser::oid_registry::OID_SIG_ED25519 {
        return None;
    }
    public.subject_public_key.data.as_ref().try_into().ok()
}

/// Lets any Ed25519 certificate through TLS: which key it must be is only known
/// from the statement the validator then sends, and nothing is answered before
/// that statement has been checked.
#[derive(Debug)]
struct AnyValidator {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for AnyValidator {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        ed25519_key(end_entity)
            .ok_or_else(|| rustls::Error::General("not an Ed25519 certificate".into()))?;
        Ok(ServerCertVerified::assertion())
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
        vec![SignatureScheme::ED25519]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::Entry;
    use crate::storagev1::{SampledCommitment, ValidatorTlsStatement};
    use ed25519_dalek::{Signer, SigningKey};

    const TLS_KEY: Hash = [8; 32];

    fn duty() -> Duty {
        let sums = Sums::new(vec![Entry {
            blob_id: [1; 32],
            root: [2; 32],
            leaves: 7,
        }])
        .unwrap();
        Duty {
            genesis: [3; 32],
            round: 9,
            seed: [4; 32],
            node: [5; 32],
            held: vec![Held {
                tenant: [6; 32],
                owner: [7; 32],
                sums,
            }],
        }
    }

    /// The message an honest validator sends for `duty`.
    fn signed(duty: &Duty, key: &SigningKey, expires: u64) -> (Validator, StorageChallenge) {
        let validator = Validator {
            account: key.verifying_key().to_bytes(),
            key: key.verifying_key().to_bytes(),
            address: String::new(),
        };
        let challenge = Challenge {
            genesis: duty.genesis,
            seed: duty.seed,
            node: duty.node,
            validator: validator.account,
            nonce: [1; 32],
        };
        let commitment = duty.held[0].sums.commitment();
        let message = StorageChallenge {
            round: duty.round,
            nonce: challenge.nonce.to_vec(),
            time_unix: 1,
            commitments: vec![SampledCommitment {
                tenant: duty.held[0].tenant.to_vec(),
                root_hash: commitment.root.to_vec(),
                leaf_count: commitment.leaves,
            }],
            signature: key
                .sign(&challenge_statement(&challenge, duty.round, 1))
                .to_vec(),
            tls: Some(ValidatorTlsStatement {
                expires_unix: expires,
                signature: key
                    .sign(&tls_statement(
                        &duty.genesis,
                        &validator.account,
                        &TLS_KEY,
                        expires,
                    ))
                    .to_vec(),
            }),
        };
        (validator, message)
    }

    #[test]
    fn only_what_the_validator_signed_for_this_connection_is_answered() {
        let duty = duty();
        let key = SigningKey::from_bytes(&[11; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (validator, message) = signed(&duty, &key, now + 3600);
        assert!(read_challenge(&duty, &validator, &TLS_KEY, &message).is_ok());
        assert!(check_commitments(&duty, &message).is_ok());

        // Another TLS key: someone between the two.
        assert!(read_challenge(&duty, &validator, &[9; 32], &message).is_err());
        // Another account than the one dialled.
        let other = Validator {
            account: [12; 32],
            ..validator.clone()
        };
        assert!(read_challenge(&duty, &other, &TLS_KEY, &message).is_err());
        // Another round, an unsigned time, a statement too old or too far.
        let mut late = message.clone();
        late.round += 1;
        assert!(read_challenge(&duty, &validator, &TLS_KEY, &late).is_err());
        let mut moved = message.clone();
        moved.time_unix += 1;
        assert!(read_challenge(&duty, &validator, &TLS_KEY, &moved).is_err());
        for expires in [now - 3600, now + 3 * 24 * 3600] {
            let (validator, message) = signed(&duty, &key, expires);
            assert!(read_challenge(&duty, &validator, &TLS_KEY, &message).is_err());
        }
        // Commitments that are not the chain's.
        let mut more = message.clone();
        more.commitments[0].leaf_count += 1;
        assert!(matches!(
            check_commitments(&duty, &more),
            Err(AttendError::Refused(_))
        ));
    }

    #[tokio::test]
    async fn an_address_that_is_not_public_is_not_dialled() {
        let dir = tempfile::tempdir().unwrap();
        let identity =
            Arc::new(Ed25519IdentityManager::generate(dir.path().join("node.key")).unwrap());
        std::fs::create_dir_all(dir.path().join("store")).unwrap();
        let store = Store::open(
            &dir.path().join("store"),
            crate::store::Limits {
                quota_bytes: 0,
                min_blob_bytes: 1,
                max_blob_bytes: 1,
                tenants: Default::default(),
                grant_keys: Default::default(),
            },
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let node = Responder::new(identity, [0; 32], store, false);
        for address in [address.as_str(), "10.0.0.1:1", "[::1]:1", "localhost:1"] {
            let error = node.dial(address).await.err().unwrap();
            assert_eq!(error.to_string(), "the address is not public", "{address}");
        }
        // Nothing reached the listener.
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    }

    #[test]
    fn a_validators_words_are_cut_and_escaped() {
        let error = status_error(tonic::Status::invalid_argument(format!(
            "no\n\u{1b}[2Jforged line {}",
            "x".repeat(1000)
        )));
        let text = error.to_string();
        assert!(matches!(error, AttendError::Refused(_)));
        assert_eq!(text.len(), 200);
        assert!(text.starts_with("no\\n\\u{1b}[2Jforged line "));
        assert!(text.chars().all(|c| c.is_ascii_graphic() || c == ' '));
    }
}
