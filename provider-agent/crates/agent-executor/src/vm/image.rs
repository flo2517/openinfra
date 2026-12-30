//! ADR-033 §4: VM boot images (qcow2 by convention) are fetched over
//! HTTPS and verified against a pinned SHA-256 digest **before** any
//! caller ever gets a path back to boot from -- the same "never run
//! before the artifact matches what was promised" discipline
//! issue #154/#155 already established for Docker image pulls, applied
//! to the necessarily different (no OCI registry concept for a raw disk
//! image) VM transport.
//!
//! Testability: a real HTTPS fetch needs network access no unit test
//! should depend on, so the fetch itself is behind an injectable
//! `ImageFetcher` trait -- the same `CommandRunner`/`KvmProbe` pattern
//! this codebase already uses for "this needs a real external resource".
//! `fetch_and_verify_image`'s digest-mismatch rejection is fully
//! unit-tested against a `FakeImageFetcher` with canned, wrong-digest
//! bytes -- see this module's tests.

use crate::ExecutorError;
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Streams a VM boot image from `url` into the file `dest` (which must not
/// exist yet) and returns the SHA-256 of the bytes written, computed on the
/// way. On any error the file is removed. `HttpsImageFetcher` is the real
/// implementation (reqwest, rustls); tests substitute a fake that writes
/// canned bytes, never touching the network.
#[async_trait]
pub trait ImageFetcher: Send + Sync {
    async fn fetch_to_file(&self, url: &str, dest: &Path) -> Result<String, ExecutorError>;
}

/// The most bytes one VM image download may hold. An image is a qcow2 file of a few GiB at most.
pub const MAX_IMAGE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// How long one VM image download may take, from request to last byte.
pub const IMAGE_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

pub struct HttpsImageFetcher {
    max_bytes: u64,
    /// Whether an image may come from an address inside the host's own networks. Off in
    /// production; only the loopback tests turn it on.
    allow_internal: bool,
    /// Extra trust roots the operator named (`vm_image_trust_root`); empty by default.
    extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl HttpsImageFetcher {
    /// Redirects are not followed: a redirect could send the download to an
    /// address the Agent should not reach, so it is refused as a failed fetch.
    pub fn new() -> Self {
        Self::with_limits(MAX_IMAGE_BYTES)
    }

    fn with_limits(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            allow_internal: false,
            extra_roots: Vec::new(),
        }
    }

    /// The production fetcher, with the operator's extra trust roots when a file is named.
    pub fn with_trust_root(path: Option<&Path>) -> Result<Self, ExecutorError> {
        let extra_roots = match path {
            Some(path) => load_trust_root_below(path, Path::new("/"), 0)?,
            None => Vec::new(),
        };
        Ok(Self {
            max_bytes: MAX_IMAGE_BYTES,
            allow_internal: false,
            extra_roots,
        })
    }

    /// The same as `with_trust_root`, with the folder's base and owner named: a test runs as its own
    /// user, so it checks its own folders the way root checks the Agent's.
    #[cfg(test)]
    fn with_trust_root_below(
        path: Option<&Path>,
        from: &Path,
        folder_owner: u32,
    ) -> Result<Self, ExecutorError> {
        let extra_roots = match path {
            Some(path) => load_trust_root_below(path, from, folder_owner)?,
            None => Vec::new(),
        };
        Ok(Self {
            max_bytes: MAX_IMAGE_BYTES,
            allow_internal: false,
            extra_roots,
        })
    }

    #[cfg(test)]
    fn with_test_limits(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            allow_internal: true,
            extra_roots: Vec::new(),
        }
    }

    /// Resolves the image's host once, refuses an address inside the host's own networks
    /// (unless allowed), and returns a client that dials exactly that address.
    async fn pinned_client(&self, url: &str) -> Result<reqwest::Client, ExecutorError> {
        let parsed = reqwest::Url::parse(url)
            .map_err(|error| ExecutorError::InvalidRequest(format!("vm_image_url: {error}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| ExecutorError::InvalidRequest("vm_image_url has no host".to_string()))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| ExecutorError::Engine(format!("resolving {host}: {error}")))?
            .collect();
        if addresses.is_empty() {
            return Err(ExecutorError::Engine(format!(
                "resolving {host}: no address"
            )));
        }
        if !self.allow_internal
            && addresses
                .iter()
                .any(|address| !agent_core::lease_endpoint_record::is_public(&address.to_string()))
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "vm_image_url {host} resolves to an address inside the host's own networks"
            )));
        }
        self.client_for(&host, &addresses)
    }

    /// A client that dials the host at these addresses, in order, and never resolves it again:
    /// the addresses are the ones checked above. A first address that is unreachable (an IPv6
    /// one on a host with no IPv6 route, for example) falls through to the next, as curl's does.
    fn client_for(
        &self,
        host: &str,
        addresses: &[std::net::SocketAddr],
    ) -> Result<reqwest::Client, ExecutorError> {
        let config = image_tls_config(&self.extra_roots)?;
        let builder = reqwest::Client::builder()
            .use_preconfigured_tls(config)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(30))
            .timeout(IMAGE_FETCH_TIMEOUT)
            // A proxy from the environment would resolve the name again, outside this check.
            .no_proxy()
            .resolve_to_addrs(host, addresses);
        builder
            .build()
            .map_err(|error| ExecutorError::Engine(format!("building the image client: {error}")))
    }
}

/// Addresses inside a host's own networks, which an image must not come from: loopback,
/// private, link-local, shared (CGNAT), unspecified, multicast, broadcast, and IPv6 unique-local.
pub fn is_internal(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_internal(std::net::IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

impl Default for HttpsImageFetcher {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ImageFetcher for HttpsImageFetcher {
    async fn fetch_to_file(&self, url: &str, dest: &Path) -> Result<String, ExecutorError> {
        let client = self.pinned_client(url).await?;
        // The customer gets a short message; the full chain of the cause stays in the provider's log.
        let mut response = client.get(url).send().await.map_err(|error| {
            tracing::warn!(
                url = %log_text(url),
                cause = %log_text(&error_chain(&error)),
                "fetching a VM image failed"
            );
            ExecutorError::Engine("the VM image could not be fetched".to_string())
        })?;
        // The client follows no redirect (ADR-048 Amendment 1): a redirecting address is refused, and the customer
        // is told to use the file's direct address. The status stays in the provider's log.
        if response.status().is_redirection() {
            tracing::warn!(url = %log_text(url), status = %response.status(), "fetching a VM image failed: the address redirects");
            return Err(ExecutorError::Engine(
                "the VM image's address redirects, and the Agent does not follow redirects: use the file's direct address"
                    .to_string(),
            ));
        }
        if !response.status().is_success() {
            tracing::warn!(url = %log_text(url), status = %response.status(), "fetching a VM image failed");
            return Err(ExecutorError::Engine(
                "the VM image could not be fetched".to_string(),
            ));
        }
        // Checked before a byte is written: the length the server gives, or
        // the whole limit when it gives none, must fit on the disk.
        let needed = response.content_length().unwrap_or(self.max_bytes);
        if needed > self.max_bytes {
            return Err(too_large(url, self.max_bytes));
        }
        let folder = dest.parent().unwrap_or_else(|| Path::new("."));
        let free = free_bytes(folder).map_err(|error| {
            ExecutorError::Engine(format!("checking free disk for VM image {url}: {error}"))
        })?;
        check_space(url, free, needed)?;

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)
            .await
            .map_err(|error| ExecutorError::Engine(format!("creating VM image file: {error}")))?;
        let digest = match stream_into(url, &mut response, &mut file, self.max_bytes).await {
            Ok(digest) => digest,
            Err(error) => {
                drop(file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err(error);
            }
        };
        if let Err(error) = file.sync_all().await {
            drop(file);
            let _ = tokio::fs::remove_file(dest).await;
            return Err(ExecutorError::Engine(format!(
                "syncing VM image file: {error}"
            )));
        }
        Ok(digest)
    }
}

fn too_large(url: &str, max_bytes: u64) -> ExecutorError {
    ExecutorError::Engine(format!(
        "VM image {url} is larger than the {max_bytes}-byte limit"
    ))
}

/// Writes the body to `file` a chunk at a time, hashing as it goes. Stops
/// with an error past `max_bytes`; the caller removes the file on any error.
async fn stream_into(
    url: &str,
    response: &mut reqwest::Response,
    file: &mut tokio::fs::File,
    max_bytes: u64,
) -> Result<String, ExecutorError> {
    use tokio::io::AsyncWriteExt;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        ExecutorError::Engine(format!("reading VM image body for {url}: {error}"))
    })? {
        written += chunk.len() as u64;
        if written > max_bytes {
            return Err(too_large(url, max_bytes));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(|error| {
            ExecutorError::Engine(format!("writing VM image for {url}: {error}"))
        })?;
    }
    file.flush()
        .await
        .map_err(|error| ExecutorError::Engine(format!("writing VM image for {url}: {error}")))?;
    Ok(hex::encode(<[u8; 32]>::from(hasher.finalize())))
}

/// The bytes available to a non-root user on the filesystem holding `path`.
pub(super) fn free_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has a NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string and `stat` is a
    // properly sized, zero-initialized out-parameter owned by this frame.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

/// Refuses a download that would not fit in the free space.
pub(super) fn check_space(url: &str, free: u64, needed: u64) -> Result<(), ExecutorError> {
    if free < needed {
        return Err(ExecutorError::Engine(format!(
            "not enough free disk for VM image {url}: {needed} bytes needed, {free} free"
        )));
    }
    Ok(())
}

/// The error and each cause under it: reqwest's own message says only "error sending request",
/// and the cause (a connect, a TLS or a name error) is one level down.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// The TLS configuration of the image client: TLS 1.3 only, the ADR-048 groups and cipher suites, the
/// Amendment 1 signatures (see `agent_tls::image_client_crypto_provider`), the built-in public roots
/// and the operator's own roots. No client certificate. It is built here and given to this client
/// alone; the process default provider is not touched.
fn image_tls_config(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::ClientConfig, ExecutorError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in extra_roots {
        roots
            .add(root.clone())
            .map_err(|error| ExecutorError::Engine(format!("the image trust root: {error}")))?;
    }
    let provider = std::sync::Arc::new(agent_tls::image_client_crypto_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ExecutorError::Engine(format!("the image TLS versions: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

/// The largest trust root file the Agent reads: a bundle of a few certificates is far below it.
const MAX_TRUST_ROOT_BYTES: u64 = 1024 * 1024;

/// Reads the operator's trust root file. Refused unless it is a plain file that the Agent's user or
/// root owns, that nobody else can write, that sits in a folder checked the same way, and that holds
/// at least one PEM certificate. Only certificates are read; a private key in it is refused.
fn load_trust_root_below(
    path: &Path,
    from: &Path,
    folder_owner: u32,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, ExecutorError> {
    use std::os::unix::fs::MetadataExt;
    let refused = |reason: String| {
        ExecutorError::InvalidRequest(format!("the VM image trust root is refused: {reason}"))
    };
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| refused(format!("{}: {error}", path.display())))?;
    if !metadata.file_type().is_file() {
        return Err(refused(format!("{} is not a plain file", path.display())));
    }
    let owner = metadata.uid();
    if owner != 0 && owner != crate::vm::unsafe_effective_uid() {
        return Err(refused(format!(
            "{} is owned by another user",
            path.display()
        )));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(refused(format!("{} is writable by others", path.display())));
    }
    if metadata.len() > MAX_TRUST_ROOT_BYTES {
        return Err(refused(format!(
            "{} is larger than the limit",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| refused(format!("{} has no folder", path.display())))?;
    super::check_vm_folder_below(parent, from, folder_owner)
        .map_err(|error| refused(error.to_string()))?;
    let bytes =
        std::fs::read(path).map_err(|error| refused(format!("{}: {error}", path.display())))?;
    if bytes
        .windows(b"PRIVATE KEY".len())
        .any(|window| window == b"PRIVATE KEY")
    {
        return Err(refused("the file holds a private key".to_string()));
    }
    use rustls::pki_types::pem::PemObject;
    let roots = rustls::pki_types::CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            refused(format!(
                "{} is not PEM certificates: {error}",
                path.display()
            ))
        })?;
    if roots.is_empty() {
        return Err(refused(format!("{} holds no certificate", path.display())));
    }
    // A bad root is refused at the start, not at every customer's download.
    image_tls_config(&roots).map_err(|_| {
        refused(format!(
            "{} holds something that is not a certificate",
            path.display()
        ))
    })?;
    Ok(roots)
}

/// Text from the customer (the URL) or from the server it names (the names in its certificate) as it goes in the
/// provider's log: at most 512 characters, with line breaks and other control characters escaped.
fn log_text(text: &str) -> String {
    text.chars()
        .take(512)
        .flat_map(char::escape_debug)
        .collect()
}

/// `vm_image_sha256` must be exactly 64 lowercase hex characters --
/// matching `workloadapi.digestImage`'s `name@sha256:<64 hex>`
/// convention on the wire (lowercase only, no ambiguity between two
/// textually-different-but-semantically-equal digest strings).
pub fn validate_sha256_hex(digest_hex: &str) -> Result<(), ExecutorError> {
    if digest_hex.len() != 64
        || !digest_hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        || digest_hex.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return Err(ExecutorError::InvalidRequest(
            "vm_image_sha256 must be exactly 64 lowercase hex characters".to_string(),
        ));
    }
    Ok(())
}

/// Fetches `url` (which must be `https://`) and verifies its SHA-256
/// digest matches `expected_sha256_hex` **before** this function ever
/// returns a path a caller could boot from -- the digest is computed
/// against the fetched bytes in memory first; nothing is written to the
/// content-addressed cache at all on a mismatch, so a wrong-digest fetch
/// can never leave a partially-trusted artifact behind.
///
/// Content-addressed caching (ADR-033 §4): `cache_dir/<digest>.qcow2` is
/// trusted and returned without a re-fetch if it already exists -- its
/// filename *is* its already-verified digest, so a repeated deploy of
/// the same digest never re-downloads. A fresh fetch is written via a
/// temp-file-then-rename so a crash mid-write can never leave a
/// half-written file sitting at the final, trusted cache path.
pub async fn fetch_and_verify_image(
    fetcher: &dyn ImageFetcher,
    cache_dir: &Path,
    url: &str,
    expected_sha256_hex: &str,
) -> Result<PathBuf, ExecutorError> {
    validate_sha256_hex(expected_sha256_hex)?;
    if !url.starts_with("https://") {
        return Err(ExecutorError::InvalidRequest(
            "vm_image_url must use https://".to_string(),
        ));
    }
    let cached_path = cache_dir.join(format!("{expected_sha256_hex}.qcow2"));
    if cached_path.exists() {
        return Ok(cached_path);
    }
    std::fs::create_dir_all(cache_dir)
        .map_err(|error| ExecutorError::Engine(format!("creating VM image cache dir: {error}")))?;
    let temp_path = cache_dir.join(format!(
        "{expected_sha256_hex}.qcow2.tmp-{}",
        uuid::Uuid::new_v4()
    ));
    let actual_hex = fetcher.fetch_to_file(url, &temp_path).await?;
    if actual_hex != expected_sha256_hex {
        let _ = std::fs::remove_file(&temp_path);
        return Err(ExecutorError::InvalidRequest(format!(
            "VM image digest mismatch for {url}: expected {expected_sha256_hex}, got {actual_hex}"
        )));
    }
    if let Err(error) = std::fs::rename(&temp_path, &cached_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(ExecutorError::Engine(format!(
            "finalizing fetched VM image cache entry: {error}"
        )));
    }
    Ok(cached_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct FakeImageFetcher {
        bytes: Vec<u8>,
        calls: StdMutex<Vec<String>>,
    }

    impl FakeImageFetcher {
        fn returning(bytes: Vec<u8>) -> Self {
            Self {
                bytes,
                calls: StdMutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl ImageFetcher for FakeImageFetcher {
        async fn fetch_to_file(&self, url: &str, dest: &Path) -> Result<String, ExecutorError> {
            self.calls.lock().expect("calls lock").push(url.to_string());
            std::fs::write(dest, &self.bytes)
                .map_err(|error| ExecutorError::Engine(format!("fake write: {error}")))?;
            Ok(sha256_hex(&self.bytes))
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex::encode(<[u8; 32]>::from(hasher.finalize()))
    }

    #[tokio::test]
    async fn fetches_and_caches_an_image_whose_digest_matches() {
        let directory = tempfile::tempdir().expect("dir");
        let bytes = b"a fake qcow2 image".to_vec();
        let digest = sha256_hex(&bytes);
        let fetcher = FakeImageFetcher::returning(bytes.clone());

        let path = fetch_and_verify_image(
            &fetcher,
            directory.path(),
            "https://example.com/image.qcow2",
            &digest,
        )
        .await
        .expect("verified fetch");

        assert_eq!(std::fs::read(&path).expect("read cached image"), bytes);
        assert_eq!(fetcher.calls.lock().expect("calls").len(), 1);

        // Second call for the same digest must be served from the
        // content-addressed cache, not re-fetched.
        let second = fetch_and_verify_image(
            &fetcher,
            directory.path(),
            "https://example.com/image.qcow2",
            &digest,
        )
        .await
        .expect("cached fetch");
        assert_eq!(second, path);
        assert_eq!(
            fetcher.calls.lock().expect("calls").len(),
            1,
            "a cached digest must never be re-fetched"
        );
    }

    #[tokio::test]
    async fn rejects_a_mismatched_digest_before_writing_anything_to_the_cache() {
        let directory = tempfile::tempdir().expect("dir");
        let fetcher = FakeImageFetcher::returning(b"actual bytes".to_vec());
        let wrong_digest = sha256_hex(b"a completely different image");

        let result = fetch_and_verify_image(
            &fetcher,
            directory.path(),
            "https://example.com/image.qcow2",
            &wrong_digest,
        )
        .await;

        assert!(result.is_err(), "a mismatched digest must be rejected");
        assert!(
            std::fs::read_dir(directory.path())
                .expect("read cache dir")
                .next()
                .is_none(),
            "a rejected image must leave nothing behind in the cache dir -- \
             confirms verification happens before any boot-relevant artifact exists on disk"
        );
    }

    #[tokio::test]
    async fn rejects_a_non_https_url_without_ever_calling_the_fetcher() {
        let directory = tempfile::tempdir().expect("dir");
        let fetcher = FakeImageFetcher::returning(b"irrelevant".to_vec());

        let result = fetch_and_verify_image(
            &fetcher,
            directory.path(),
            "http://example.com/image.qcow2",
            &sha256_hex(b"irrelevant"),
        )
        .await;

        assert!(result.is_err());
        assert!(
            fetcher.calls.lock().expect("calls").is_empty(),
            "a non-https URL must be rejected before ever fetching"
        );
    }

    #[test]
    fn validate_sha256_hex_rejects_wrong_length_and_uppercase() {
        assert!(validate_sha256_hex(&"a".repeat(64)).is_ok());
        assert!(validate_sha256_hex(&"a".repeat(63)).is_err());
        assert!(validate_sha256_hex(&"A".repeat(64)).is_err());
        assert!(validate_sha256_hex("not-hex-at-all").is_err());
    }

    /// Serves one canned HTTP response on a local port and returns its URL.
    async fn serve_once(response: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}/image.qcow2")
    }

    #[tokio::test]
    async fn an_image_from_an_internal_address_is_refused_before_any_connection() {
        let directory = tempfile::tempdir().expect("dir");
        let dest = directory.path().join("image.part");
        let error = HttpsImageFetcher::new()
            .fetch_to_file("https://127.0.0.1:9/image.qcow2", &dest)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("inside the host's own networks"),
            "got: {error}"
        );
        assert!(!dest.exists());
    }

    #[test]
    fn internal_addresses_are_recognised() {
        for text in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "172.16.5.5",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::5",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_internal(text.parse().unwrap()), "{text} is internal");
        }
        for text in ["93.184.216.34", "2606:4700::1111"] {
            assert!(!is_internal(text.parse().unwrap()), "{text} is public");
        }
    }

    #[tokio::test]
    async fn a_name_whose_first_address_is_unreachable_is_fetched_from_the_next() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // a port with nothing listening: the first address refuses the connection
        let closed = {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nimage",
                    )
                    .await;
                let _ = stream.shutdown().await;
            }
        });
        // the name is "images.test": its addresses are the two above, the unreachable one first
        let client = HttpsImageFetcher::with_test_limits(MAX_IMAGE_BYTES)
            .client_for("images.test", &[closed, live])
            .expect("client");
        let response = client
            .get("http://images.test/image.qcow2")
            .send()
            .await
            .expect("the second address serves the fetch");
        assert!(response.status().is_success(), "{}", response.status());
        assert_eq!(response.bytes().await.unwrap().as_ref(), b"image");
    }

    /// A self-signed Ed25519 certificate with no key: the fixture for a trust root file.
    const TRUST_ROOT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBazCCAR2gAwIBAgIUKhfqGEPisuIrKMGFipCdaOXQcAkwBQYDK2VwMCoxKDAm\nBgNVBAMMH29wZW5pbmZyYSBpbWFnZSB0cnVzdCByb290IHRlc3QwIBcNMjYxMjI1\nMTc0MTEwWhgPMjEyNjEyMDExNzQxMTBaMCoxKDAmBgNVBAMMH29wZW5pbmZyYSBp\nbWFnZSB0cnVzdCByb290IHRlc3QwKjAFBgMrZXADIQDz7MiEvus/VsEOZic4HfeH\nOIuq6AFdqr3Abb6azHD7WaNTMFEwHQYDVR0OBBYEFFG+OM8IEkZb/7zEfgvpeIXe\n3LXjMB8GA1UdIwQYMBaAFFG+OM8IEkZb/7zEfgvpeIXe3LXjMA8GA1UdEwEB/wQF\nMAMBAf8wBQYDK2VwA0EAbDMdZhUohiaZ62D9TRR3xjOdFkDsMp7wySAU6JD32LIB\nzQVurwqSJokO2idlvoIu3BHFge78awp+aE+lw7RXAA==\n-----END CERTIFICATE-----\n";

    /// The trust root read as this test's own user: the folder's base is the test's directory.
    fn trust_root_in(
        directory: &Path,
        path: &Path,
    ) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, ExecutorError> {
        load_trust_root_below(path, directory, crate::vm::unsafe_effective_uid())
    }

    #[test]
    fn a_trust_root_file_is_read_only_when_it_is_a_checked_certificate_file() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().expect("dir");
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("mode");
        let root = directory.path().join("roots.pem");
        std::fs::write(&root, TRUST_ROOT_PEM).expect("write");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o644)).expect("mode");
        assert_eq!(
            trust_root_in(directory.path(), &root).expect("read").len(),
            1
        );
        assert!(HttpsImageFetcher::with_trust_root_below(
            Some(root.as_path()),
            directory.path(),
            crate::vm::unsafe_effective_uid()
        )
        .is_ok());
        assert!(HttpsImageFetcher::with_trust_root_below(
            None,
            directory.path(),
            crate::vm::unsafe_effective_uid()
        )
        .is_ok());

        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o666)).expect("mode");
        assert!(
            trust_root_in(directory.path(), &root).is_err(),
            "a file others can write is refused"
        );
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o644)).expect("mode");

        let link = directory.path().join("link.pem");
        std::os::unix::fs::symlink(&root, &link).expect("link");
        assert!(
            trust_root_in(directory.path(), &link).is_err(),
            "a link is not a plain file"
        );

        let key = directory.path().join("key.pem");
        std::fs::write(
            &key,
            format!(
                "{TRUST_ROOT_PEM}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
            ),
        )
        .expect("write");
        assert!(
            trust_root_in(directory.path(), &key).is_err(),
            "a file with a private key is refused"
        );

        let text = directory.path().join("text.pem");
        std::fs::write(&text, "not a certificate\n").expect("write");
        assert!(
            trust_root_in(directory.path(), &text).is_err(),
            "text that is not PEM certificates is refused"
        );

        let garbage = directory.path().join("garbage.pem");
        std::fs::write(
            &garbage,
            "-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n",
        )
        .expect("write");
        assert!(
            trust_root_in(directory.path(), &garbage).is_err(),
            "a PEM block that holds no certificate is refused at the start"
        );
    }

    #[test]
    fn a_trust_root_is_added_to_the_image_client_and_only_to_it() {
        let directory = tempfile::tempdir().expect("dir");
        std::fs::set_permissions(
            directory.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("mode");
        let root = directory.path().join("roots.pem");
        std::fs::write(&root, TRUST_ROOT_PEM).expect("write");
        std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .expect("mode");
        let fetcher = HttpsImageFetcher::with_trust_root_below(
            Some(root.as_path()),
            directory.path(),
            crate::vm::unsafe_effective_uid(),
        )
        .expect("fetcher");
        assert_eq!(fetcher.extra_roots.len(), 1);
        let address: std::net::SocketAddr = "192.0.2.1:443".parse().expect("address");
        assert!(fetcher.client_for("images.test", &[address]).is_ok());
        assert!(HttpsImageFetcher::new().extra_roots.is_empty());
    }

    #[test]
    fn a_url_cannot_write_lines_of_its_own_in_the_log() {
        // The URL parser drops line breaks, so this one is fetched like any other.
        let url = "https://images.test/a\nWARN forged\u{1b}[31m";
        assert!(reqwest::Url::parse(url).is_ok());
        assert!(!log_text(url).chars().any(char::is_control));
        assert_eq!(log_text(&"a".repeat(9_000)).len(), 512);
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let directory = tempfile::tempdir().expect("dir");
        let dest = directory.path().join("image.part");
        let url = serve_once(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        )
        .await;
        let error = HttpsImageFetcher::with_test_limits(MAX_IMAGE_BYTES)
            .fetch_to_file(&url, &dest)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("redirects") && error.to_string().contains("direct address"),
            "got: {error}"
        );
        assert!(
            !error.to_string().contains("302"),
            "the status stays in the provider's log: {error}"
        );
        assert!(!dest.exists(), "nothing is written for a refused fetch");
    }

    #[tokio::test]
    async fn an_image_announced_over_the_limit_is_refused_before_any_byte_is_written() {
        let directory = tempfile::tempdir().expect("dir");
        let dest = directory.path().join("image.part");
        let url = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                .iter()
                .copied()
                .chain(std::iter::repeat_n(7u8, 100))
                .collect(),
        )
        .await;
        let error = HttpsImageFetcher::with_test_limits(10)
            .fetch_to_file(&url, &dest)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("10-byte limit"), "got: {error}");
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn an_image_that_grows_past_the_limit_is_cut_off_and_its_file_removed() {
        let directory = tempfile::tempdir().expect("dir");
        let dest = directory.path().join("image.part");
        // No Content-Length: the body is read until the server closes.
        let url = serve_once(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                .iter()
                .copied()
                .chain(std::iter::repeat_n(7u8, 100))
                .collect(),
        )
        .await;
        let error = HttpsImageFetcher::with_test_limits(10)
            .fetch_to_file(&url, &dest)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("10-byte limit"), "got: {error}");
        assert!(!dest.exists(), "a partial image is removed on error");
    }

    #[tokio::test]
    async fn an_image_within_the_limit_is_streamed_and_hashed() {
        let directory = tempfile::tempdir().expect("dir");
        let dest = directory.path().join("image.part");
        let url = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
        )
        .await;
        let digest = HttpsImageFetcher::with_test_limits(10)
            .fetch_to_file(&url, &dest)
            .await
            .unwrap();
        assert_eq!(digest, sha256_hex(b"hello"));
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
    }

    #[test]
    fn a_download_that_does_not_fit_in_the_free_space_is_refused() {
        assert!(check_space("u", 100, 100).is_ok());
        let error = check_space("u", 99, 100).unwrap_err();
        assert!(
            error.to_string().contains("not enough free disk"),
            "got: {error}"
        );
    }

    #[test]
    fn free_space_is_reported_for_an_existing_folder() {
        let directory = tempfile::tempdir().expect("dir");
        assert!(free_bytes(directory.path()).expect("statvfs") > 0);
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// One leaf for the local server: its certificate, its key, and the CA that signed it.
    struct Leaf {
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        ca: CertificateDer<'static>,
    }

    fn openssl(args: &[&str]) {
        let status = Command::new("openssl")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("openssl must be installed for the TLS tests");
        assert!(status.success(), "openssl {args:?} failed");
    }

    /// The two curves ADR-048 prohibits and the image hosts' certificates use, by the names `openssl
    /// genpkey` knows: these tests prove that they are refused.
    const NIST_CURVES: [(&str, &str); 2] = [("P-256", "sha256"), ("P-384", "sha384")];

    fn ec_key(curve: &str, out: &str) {
        let option = format!("ec_paramgen_curve:{curve}");
        openssl(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            &option,
            "-out",
            out,
        ]);
    }

    /// Builds a CA and a leaf for `san`. `key` is the leaf's key type (`rsa:2048`, or a name of `NIST_CURVES`), `digest`
    /// is what the CA signs with, and `ca_is_other` makes the leaf's issuer a CA no client trusts.
    fn make_leaf(dir: &Path, key: &str, digest: &str, san: &str, ca_is_other: bool) -> Leaf {
        let d = |name: &str| dir.join(name).to_string_lossy().into_owned();
        let prefix = if ca_is_other { "other" } else { "ca" };
        let ca_key = d(&format!("{prefix}.key"));
        let ca_pem = d(&format!("{prefix}.pem"));
        if !Path::new(&ca_pem).exists() {
            openssl(&[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &ca_key,
                "-out",
                &ca_pem,
                "-subj",
                "/CN=openinfra-test-ca",
                "-days",
                "2",
                "-sha256",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ]);
        }
        let leaf_key = d("leaf.key");
        if !key.starts_with("rsa:") {
            ec_key(key, &leaf_key);
        } else {
            let bits = key.trim_start_matches("rsa:");
            openssl(&["genrsa", "-out", &leaf_key, bits]);
        }
        let csr = d("leaf.csr");
        openssl(&[
            "req",
            "-new",
            "-key",
            &leaf_key,
            "-subj",
            &format!("/CN={san}"),
            "-out",
            &csr,
        ]);
        let ext = d("leaf.ext");
        std::fs::write(
            &ext,
            format!("subjectAltName=DNS:{san}\nbasicConstraints=CA:FALSE\n"),
        )
        .unwrap();
        let leaf_pem = d("leaf.pem");
        openssl(&[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &ca_pem,
            "-CAkey",
            &ca_key,
            "-set_serial",
            "1",
            "-out",
            &leaf_pem,
            "-days",
            "2",
            &format!("-{digest}"),
            "-extfile",
            &ext,
        ]);
        let cert = CertificateDer::from_pem_file(&leaf_pem).unwrap();
        let key = PrivateKeyDer::from_pem_file(&leaf_key).unwrap();
        let ca = CertificateDer::from_pem_file(&ca_pem).unwrap();
        Leaf { cert, key, ca }
    }

    fn server_config(
        leaf: &Leaf,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> rustls::ServerConfig {
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.cert.clone()], leaf.key.clone_key())
        .unwrap()
    }

    /// A TLS server on a local port that answers one request with a small body, then closes.
    async fn serve(config: rustls::ServerConfig) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut request = [0u8; 2048];
                    let _ = tls.read(&mut request).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                        .await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        port
    }

    /// Fetches from the local server through the image client, trusting `ca` as an operator root.
    async fn fetch(
        port: u16,
        ca: &CertificateDer<'static>,
        name: &str,
        dir: &Path,
    ) -> Result<String, ExecutorError> {
        let mut fetcher = HttpsImageFetcher::with_test_limits(1 << 20);
        fetcher.extra_roots = vec![ca.clone()];
        let url = format!("https://{name}:{port}/image.img");
        fetcher.fetch_to_file(&url, &dir.join("image.img")).await
    }

    const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

    #[tokio::test]
    async fn an_rsa_2048_pss_chain_is_accepted_by_the_image_client() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = make_leaf(dir.path(), "rsa:2048", "sha256", "localhost", false);
        let port = serve(server_config(&leaf, TLS13)).await;
        let result = fetch(port, &leaf.ca, "localhost", dir.path()).await;
        assert!(
            result.is_ok(),
            "an RSA 2048 chain must be accepted: {result:?}"
        );
    }

    #[tokio::test]
    async fn an_rsa_1024_issuer_key_is_refused_by_the_image_client() {
        // A server cannot sign with a 1024-bit key (aws-lc refuses it), so the 1024-bit key sits in
        // the chain: a 1024-bit intermediate issues the server's 2048-bit leaf. The leaf's signature is
        // checked with the intermediate's key, which must be refused.
        let dir = tempfile::tempdir().unwrap();
        let root = make_leaf(dir.path(), "rsa:2048", "sha256", "localhost", false);
        let d = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let (inter_key, inter_csr, inter_pem) = (d("inter.key"), d("inter.csr"), d("inter.pem"));
        let (ext_ca, leaf_key, leaf_csr, leaf_pem) = (
            d("ext_ca.cnf"),
            d("leaf2.key"),
            d("leaf2.csr"),
            d("leaf2.pem"),
        );
        openssl(&["genrsa", "-out", &inter_key, "1024"]);
        openssl(&[
            "req",
            "-new",
            "-key",
            &inter_key,
            "-subj",
            "/CN=weak-intermediate",
            "-out",
            &inter_csr,
        ]);
        std::fs::write(
            &ext_ca,
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        )
        .unwrap();
        openssl(&[
            "x509",
            "-req",
            "-in",
            &inter_csr,
            "-CA",
            &d("ca.pem"),
            "-CAkey",
            &d("ca.key"),
            "-set_serial",
            "2",
            "-out",
            &inter_pem,
            "-days",
            "2",
            "-sha256",
            "-extfile",
            &ext_ca,
        ]);
        openssl(&["genrsa", "-out", &leaf_key, "2048"]);
        openssl(&[
            "req",
            "-new",
            "-key",
            &leaf_key,
            "-subj",
            "/CN=localhost",
            "-out",
            &leaf_csr,
        ]);
        std::fs::write(
            d("leaf2.ext"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
        )
        .unwrap();
        openssl(&[
            "x509",
            "-req",
            "-in",
            &leaf_csr,
            "-CA",
            &inter_pem,
            "-CAkey",
            &inter_key,
            "-set_serial",
            "3",
            "-out",
            &leaf_pem,
            "-days",
            "2",
            "-sha256",
            "-extfile",
            &d("leaf2.ext"),
        ]);
        let chain = vec![
            CertificateDer::from_pem_file(&leaf_pem).unwrap(),
            CertificateDer::from_pem_file(&inter_pem).unwrap(),
        ];
        let key = PrivateKeyDer::from_pem_file(&leaf_key).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(TLS13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
        let port = serve(config).await;
        assert!(fetch(port, &root.ca, "localhost", dir.path())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_chain_signed_with_sha1_is_refused_by_the_image_client() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = make_leaf(dir.path(), "rsa:2048", "sha1", "localhost", false);
        let port = serve(server_config(&leaf, TLS13)).await;
        assert!(fetch(port, &leaf.ca, "localhost", dir.path())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_tls_12_only_server_is_refused_by_the_image_client() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = make_leaf(dir.path(), "rsa:2048", "sha256", "localhost", false);
        let port = serve(server_config(&leaf, &[&rustls::version::TLS12])).await;
        assert!(fetch(port, &leaf.ca, "localhost", dir.path())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_nist_curve_as_the_sites_key_is_refused_by_the_image_client() {
        for (curve, digest) in NIST_CURVES {
            let dir = tempfile::tempdir().unwrap();
            let leaf = make_leaf(dir.path(), curve, digest, "localhost", false);
            let port = serve(server_config(&leaf, TLS13)).await;
            let result = fetch(port, &leaf.ca, "localhost", dir.path()).await;
            assert!(result.is_err(), "{curve} was accepted");
        }
    }

    #[tokio::test]
    async fn a_nist_curve_as_the_issuers_key_is_refused_by_the_image_client() {
        for (curve, digest) in NIST_CURVES {
            let dir = tempfile::tempdir().unwrap();
            let d = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
            // `make_leaf` uses the CA it finds: this one has a NIST key, and the site's key is RSA.
            ec_key(curve, &d("ca.key"));
            openssl(&[
                "req",
                "-x509",
                "-key",
                &d("ca.key"),
                "-out",
                &d("ca.pem"),
                "-subj",
                "/CN=openinfra-test-ca",
                "-days",
                "2",
                "-sha256",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
            ]);
            let leaf = make_leaf(dir.path(), "rsa:2048", digest, "localhost", false);
            let port = serve(server_config(&leaf, TLS13)).await;
            let result = fetch(port, &leaf.ca, "localhost", dir.path()).await;
            assert!(result.is_err(), "an issuer on {curve} was accepted");
        }
    }

    #[tokio::test]
    async fn a_certificate_for_another_name_is_refused_by_the_image_client() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = make_leaf(dir.path(), "rsa:2048", "sha256", "other.invalid", false);
        let port = serve(server_config(&leaf, TLS13)).await;
        assert!(fetch(port, &leaf.ca, "localhost", dir.path())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_chain_from_an_unknown_issuer_is_refused_by_the_image_client() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = make_leaf(dir.path(), "rsa:2048", "sha256", "localhost", true);
        let port = serve(server_config(&leaf, TLS13)).await;
        // The client trusts the first CA only: the leaf's issuer is the second one.
        let trusted = make_leaf(dir.path(), "rsa:2048", "sha256", "localhost", false).ca;
        assert!(fetch(port, &trusted, "localhost", dir.path())
            .await
            .is_err());
    }

    /// Live check for suite 108 only (row 2f): a public address that redirects is refused by the image client,
    /// which tells the customer to use the file's direct address. Nothing is written for it. Needs the public
    /// internet, so it is ignored in the unit runs.
    #[tokio::test]
    #[ignore = "live: run by suite 108 with OPENINFRA_LIVE_IMAGE_URL, an address that redirects"]
    async fn a_redirecting_address_is_refused_through_the_image_client() {
        let url = std::env::var("OPENINFRA_LIVE_IMAGE_URL").expect("OPENINFRA_LIVE_IMAGE_URL");
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("image.img");
        let error = HttpsImageFetcher::new()
            .fetch_to_file(&url, &dest)
            .await
            .expect_err("a redirecting address must be refused");
        assert!(
            error.to_string().contains("direct address"),
            "the customer must be told to use the direct address: {error}"
        );
        assert!(!dest.exists(), "nothing is written for a refused fetch");
    }

    #[tokio::test]
    async fn an_rsa_certificate_is_still_refused_by_another_agent_client() {
        // A client of the Agent other than the image client keeps the ED25519-only provider.
        let dir = tempfile::tempdir().unwrap();
        let leaf = make_leaf(dir.path(), "rsa:2048", "sha256", "localhost", false);
        let port = serve(server_config(&leaf, TLS13)).await;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(leaf.ca.clone()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            agent_tls::openinfra_crypto_provider(),
        ))
        .with_protocol_versions(TLS13)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        assert!(connector.connect(name, tcp).await.is_err());
    }
}
