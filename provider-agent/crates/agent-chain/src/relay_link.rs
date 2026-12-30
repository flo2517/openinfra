//! The Agent's end of the link to the ingress relay (ADR-069 Amendment 5, section 9).
//!
//! The Agent listens on a Unix socket and the relay dials it: one relay at a time, of the
//! configured user (`SO_PEERCRED`). The link stays open. A new one is given the whole table,
//! then each change. Each "check" of the relay is answered from what runs at that moment, and a
//! lease whose container is no longer the one its lines name is closed.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::AbortHandle;
use tracing::{info, warn};

use crate::ingress_wiring::{RunningContainer, RunningContainers};
use crate::relay_wire::{
    answered_frame, checked_frame, envelope, parse_answer, parse_check, parse_statement,
    remove_frame, set_frame, statement_frame, AnswerRequest, Check, RelayLine, RelayWireError,
    StatementRequest, MAX_RELAY_FRAME,
};

/// How long a check waits for Docker. The relay gives up after one second; no answer in time is
/// a refusal.
pub const CHECK_WITHIN: Duration = Duration::from_millis(800);

/// How long one challenge answer may take, the chain read included. The relay waits 3 s; the
/// answer runs on its own task, so it never delays a check.
pub const ANSWER_WITHIN: Duration = Duration::from_millis(1500);
/// How often the containers behind the lines are looked at.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);
/// The longest wait for Docker in that look.
const WATCH_WITHIN: Duration = Duration::from_secs(5);
/// A relay that takes longer than this to read a frame has lost its link.
const WRITE_WITHIN: Duration = Duration::from_secs(2);
/// Changes waiting to be written, on top of the table a new link is given. A relay this far behind
/// has lost its link.
const QUEUE: usize = 1024;
/// Checks answered at once. One more is refused.
const CHECKS_AT_ONCE: usize = 64;

type Key = (u64, [u8; 32]);

struct Link {
    id: u64,
    frames: mpsc::Sender<Vec<u8>>,
    reader: AbortHandle,
    writer: AbortHandle,
}

#[derive(Default)]
struct State {
    lines: BTreeMap<Key, RelayLine>,
    link: Option<Link>,
    links_taken: u64,
    /// The chain view is too old to serve from: the table stays empty.
    closed: bool,
    /// Answers the relay's challenges. None: every challenge is refused.
    answerer: Option<Arc<dyn ChallengeAnswerer>>,
}

/// The Agent's answer to one challenge the relay has checked (ADR-069 Amendment 6). It checks the
/// gateway's signature and the Agent's own rules again, and signs only for a lease this Agent runs
/// at the host:port it publishes for that lease. `None` refuses.
#[async_trait::async_trait]
pub trait ChallengeAnswerer: Send + Sync {
    async fn answer(
        &self,
        lease: u64,
        host_port: &str,
        gateway: [u8; 32],
        expires: u64,
        msg: &[u8],
        sig: &[u8; 64],
    ) -> Option<Vec<u8>>;

    /// The provider's composite key statement (statement-wire.md). None refuses. The default refuses.
    async fn statement(&self, _lease: u64, _gateway: [u8; 32], _expires: u64) -> Option<Vec<u8>> {
        None
    }
}

impl State {
    /// Queues a frame for the relay. A link that cannot take it is dropped: the relay then
    /// closes everything, and the next one is given the whole table.
    fn send(&mut self, frame: Vec<u8>) {
        let full = self
            .link
            .as_ref()
            .is_some_and(|link| link.frames.try_send(frame).is_err());
        if full {
            self.drop_link();
        }
    }

    fn drop_link(&mut self) {
        if let Some(link) = self.link.take() {
            // Nothing still queued is sent: a relay that missed a frame must not go on serving, and
            // it closes everything once both halves of the socket are gone.
            link.reader.abort();
            link.writer.abort();
        }
    }

    fn remove(&mut self, key: Key) {
        if self.lines.remove(&key).is_some() {
            if let Ok(frame) = remove_frame(key.0, &key.1) {
                self.send(frame);
            }
        }
    }
}

struct Inner {
    state: Mutex<State>,
    containers: Arc<dyn RunningContainers>,
}

/// The table of relay lines, and the link it is sent over.
#[derive(Clone)]
pub struct RelayLink {
    inner: Arc<Inner>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Binds the socket in a folder that only the Agent and the folder's group can enter, the group
/// only to pass through (0710). The relay runs as its own user in that group: the socket takes the
/// folder's group and mode 0660, and who connects is checked by user. A missing folder is made; a
/// socket left by an earlier run is replaced.
fn bind(path: &Path) -> io::Result<UnixListener> {
    let refuse = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, why.to_owned());
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .ok_or_else(|| refuse("the relay socket needs a folder of its own"))?;
    match std::fs::DirBuilder::new().mode(0o710).create(folder) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    let found = std::fs::symlink_metadata(folder)?;
    if !found.is_dir() || found.permissions().mode() & 0o067 != 0 {
        return Err(refuse(
            "the relay socket's folder must be a folder of mode 0710 or closer",
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(old) if old.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(refuse(
                "something that is not a socket is at the relay path",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    // The folder is ours: the socket just made has our user.
    if std::fs::metadata(path)?.uid() != found.uid() {
        return Err(refuse("the relay socket's folder is another user's"));
    }
    std::os::unix::fs::chown(path, None, Some(found.gid())).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "the socket cannot take its folder's group (the Agent's user must belong to it): \
                 {error}"
            ),
        )
    })?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

impl RelayLink {
    /// Listens on `path` for the relay of user `relay_uid`. Needs a Tokio runtime.
    pub fn listen(
        path: &Path,
        relay_uid: u32,
        containers: Arc<dyn RunningContainers>,
    ) -> io::Result<Self> {
        let listener = bind(path)?;
        let link = Self {
            inner: Arc::new(Inner {
                state: Mutex::default(),
                containers,
            }),
        };
        tokio::spawn(link.clone().accept(listener, relay_uid));
        tokio::spawn(link.clone().watch());
        Ok(link)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets or replaces one line. Nothing is sent for a line already held.
    pub fn set(&self, line: RelayLine) -> Result<(), RelayWireError> {
        let frame = set_frame(&line)?;
        let key = (line.lease, line.gateway);
        let mut state = self.state();
        if !state.closed && state.lines.get(&key) != Some(&line) {
            info!(
                lease = line.lease,
                connected = state.link.is_some(),
                "ingress: a line is set for the lease"
            );
            state.lines.insert(key, line);
            state.send(frame);
        }
        Ok(())
    }

    /// Makes one gateway's line of a lease end no later than `expires`. A line that already does, or that
    /// is not held, is left as it is.
    pub fn end_by(
        &self,
        lease: u64,
        gateway: [u8; 32],
        expires: i64,
    ) -> Result<(), RelayWireError> {
        let mut state = self.state();
        let Some(held) = state.lines.get_mut(&(lease, gateway)) else {
            return Ok(());
        };
        if held.expires <= expires {
            return Ok(());
        }
        held.expires = expires;
        let frame = set_frame(held)?;
        state.send(frame);
        Ok(())
    }

    /// Ends one gateway's line of a lease.
    pub fn remove(&self, lease: u64, gateway: [u8; 32]) {
        self.state().remove((lease, gateway));
    }

    /// Ends every line of a lease.
    pub fn remove_lease(&self, lease: u64) {
        let mut state = self.state();
        let keys: Vec<Key> = state
            .lines
            .range((lease, [0; 32])..=(lease, [u8::MAX; 32]))
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            state.remove(key);
        }
    }

    /// Closes every line and takes no new one while `closed` (ADR-069 Amendment 5, section 6:
    /// the chain view is too old). The next pass after it opens again brings the lines back.
    pub fn set_closed(&self, closed: bool) {
        let mut state = self.state();
        state.closed = closed;
        if closed {
            let keys: Vec<Key> = state.lines.keys().copied().collect();
            for key in keys {
                state.remove(key);
            }
        }
    }

    /// The leases that have a line.
    pub fn leases(&self) -> BTreeSet<u64> {
        self.state().lines.keys().map(|(lease, _)| *lease).collect()
    }

    pub fn connected(&self) -> bool {
        self.state().link.is_some()
    }

    /// Where the relay serves the lease: the published `host:port` and the container port, once
    /// a relay holds a line of it.
    pub fn endpoint(&self, lease: u64) -> Option<(String, u16)> {
        let state = self.state();
        state.link.as_ref()?;
        let time = now();
        state
            .lines
            .range((lease, [0; 32])..=(lease, [u8::MAX; 32]))
            .find(|(_, line)| line.expires > time)
            .map(|(_, line)| (line.host_port.clone(), line.container_port))
    }

    async fn accept(self, listener: UnixListener, relay_uid: u32) {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    warn!(%error, "ingress: the relay socket cannot accept");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            match stream.peer_cred() {
                Ok(peer) if peer.uid() == relay_uid => self.attach(stream),
                Ok(peer) => warn!(
                    uid = peer.uid(),
                    "ingress: a caller that is not the relay's user is refused"
                ),
                Err(error) => warn!(%error, "ingress: a caller of unknown user is refused"),
            }
        }
    }

    fn attach(&self, stream: UnixStream) {
        let (read, write) = stream.into_split();
        let mut state = self.state();
        let (frames, waiting) = mpsc::channel(state.lines.len() + QUEUE);
        if state.link.is_some() {
            warn!("ingress: a second relay is refused while the first is connected");
            return;
        }
        state.links_taken += 1;
        let id = state.links_taken;
        // Queued under the lock: no change can come before the table it changes.
        let time = now();
        for line in state.lines.values().filter(|line| line.expires > time) {
            if let Ok(frame) = set_frame(line) {
                if frames.try_send(frame).is_err() {
                    warn!("ingress: the table is too large for the relay's queue");
                    return;
                }
            }
        }
        let writer = tokio::spawn(self.clone().write(id, write, waiting)).abort_handle();
        let reader = tokio::spawn(self.clone().read(id, read)).abort_handle();
        state.link = Some(Link {
            id,
            frames,
            reader,
            writer,
        });
        info!("ingress: the relay is connected");
    }

    /// The link `id` has ended, if it is still the current one.
    fn lost(&self, id: u64) {
        let mut state = self.state();
        if state.link.as_ref().is_some_and(|link| link.id == id) {
            state.drop_link();
            info!("ingress: the relay's link ended");
        }
    }

    async fn write(self, id: u64, mut to: OwnedWriteHalf, mut frames: mpsc::Receiver<Vec<u8>>) {
        while let Some(frame) = frames.recv().await {
            // A frame written in part would shift all that follows: the link ends.
            if !matches!(
                tokio::time::timeout(WRITE_WITHIN, to.write_all(&frame)).await,
                Ok(Ok(()))
            ) {
                self.lost(id);
                return;
            }
        }
    }

    async fn read(self, id: u64, mut from: OwnedReadHalf) {
        let answering = Arc::new(Semaphore::new(CHECKS_AT_ONCE));
        loop {
            let Some(request) = next_request(&mut from).await else {
                break;
            };
            match request {
                Request::Check(check) => match Arc::clone(&answering).try_acquire_owned() {
                    Ok(permit) => {
                        let this = self.clone();
                        tokio::spawn(async move {
                            this.answer(id, check).await;
                            drop(permit);
                        });
                    }
                    Err(_) => self.reply(id, check.id, false),
                },
                Request::Answer(req) => match Arc::clone(&answering).try_acquire_owned() {
                    Ok(permit) => {
                        let this = self.clone();
                        tokio::spawn(async move {
                            this.answer_challenge(id, req).await;
                            drop(permit);
                        });
                    }
                    Err(_) => self.reply_answer(id, req.id, None),
                },
                Request::Statement(req) => match Arc::clone(&answering).try_acquire_owned() {
                    Ok(permit) => {
                        let this = self.clone();
                        tokio::spawn(async move {
                            this.answer_statement(id, req).await;
                            drop(permit);
                        });
                    }
                    Err(_) => self.reply_statement(id, req.id, None),
                },
                // Point 8: an op this Agent does not know is answered ok: false, and the link stays open.
                Request::Unknown(request) => self.reply_answer(id, request, None),
            }
        }
        self.lost(id);
    }

    async fn answer_challenge(self, id: u64, req: AnswerRequest) {
        let answerer = self.state().answerer.clone();
        let host_port = self.endpoint(req.lease).map(|(host_port, _)| host_port);
        let answer = match (answerer, host_port) {
            (Some(answerer), Some(host_port)) => tokio::time::timeout(
                ANSWER_WITHIN,
                answerer.answer(
                    req.lease,
                    &host_port,
                    req.gateway,
                    req.expires,
                    &req.msg,
                    &req.sig,
                ),
            )
            .await
            .ok()
            .flatten(),
            _ => None,
        };
        self.reply_answer(id, req.id, answer);
    }

    /// The provider's key statement for a gateway the relay verified. The Agent answers only for a
    /// lease it runs, and within the answerer's own limits.
    async fn answer_statement(self, id: u64, req: StatementRequest) {
        let answerer = self.state().answerer.clone();
        let runs = self.endpoint(req.lease).is_some();
        let statement = match answerer {
            Some(answerer) if runs => tokio::time::timeout(
                ANSWER_WITHIN,
                answerer.statement(req.lease, req.gateway, req.expires),
            )
            .await
            .ok()
            .flatten(),
            _ => None,
        };
        self.reply_statement(id, req.id, statement);
    }

    /// Writes the statement reply on the link it came from, if that link is still the held one.
    fn reply_statement(&self, link: u64, request: u64, statement: Option<Vec<u8>>) {
        let mut state = self.state();
        if state.link.as_ref().is_some_and(|held| held.id == link) {
            state.send(statement_frame(request, statement.as_deref()));
        }
    }

    /// Writes the answer on the link it came from, if that link is still the held one.
    fn reply_answer(&self, link: u64, request: u64, answer: Option<Vec<u8>>) {
        let mut state = self.state();
        if state.link.as_ref().is_some_and(|held| held.id == link) {
            state.send(answered_frame(request, answer.as_deref()));
        }
    }

    /// Installs the answerer. Until one is set, every challenge is refused.
    pub fn set_answerer(&self, answerer: Arc<dyn ChallengeAnswerer>) {
        self.state().answerer = Some(answerer);
    }

    async fn answer(self, id: u64, check: Check) {
        let ok = tokio::time::timeout(CHECK_WITHIN, self.still_serves(&check))
            .await
            .unwrap_or(false);
        self.reply(id, check.id, ok);
    }

    fn reply(&self, link: u64, check: u64, ok: bool) {
        let mut state = self.state();
        if state.link.as_ref().is_some_and(|held| held.id == link) {
            state.send(checked_frame(check, ok));
        }
    }

    /// Whether the lease's line names that container and address, and it still runs there.
    async fn still_serves(&self, check: &Check) -> bool {
        let port = self
            .state()
            .lines
            .values()
            .find(|line| {
                line.lease == check.lease
                    && line.container_id == check.container_id
                    && line.container == check.container_addr
            })
            .map(|line| line.container_port);
        let Some(port) = port else {
            return false;
        };
        matches!(
            self.inner.containers.running(check.lease).await,
            Ok(Some(found)) if is(&found, port, &check.container_id, &check.container_addr)
        )
    }

    async fn watch(self) {
        let mut tick = tokio::time::interval(WATCH_EVERY);
        loop {
            tick.tick().await;
            self.close_stopped().await;
        }
    }

    /// Ends the lines whose container is no longer the lease's running one. A read that fails
    /// ends nothing: the check before each connection still refuses.
    async fn close_stopped(&self) {
        let leases: BTreeSet<u64> = self.state().lines.keys().map(|key| key.0).collect();
        for lease in leases {
            let read = self.inner.containers.running(lease);
            let found = match tokio::time::timeout(WATCH_WITHIN, read).await {
                Ok(Ok(found)) => found,
                Ok(Err(error)) => {
                    warn!(lease, %error, "ingress: cannot tell what runs the lease");
                    continue;
                }
                Err(_) => continue,
            };
            let mut state = self.state();
            let stale: Vec<Key> = state
                .lines
                .iter()
                .filter(|((of, _), line)| {
                    *of == lease
                        && !found.as_ref().is_some_and(|found| {
                            is(
                                found,
                                line.container_port,
                                &line.container_id,
                                &line.container,
                            )
                        })
                })
                .map(|(key, _)| *key)
                .collect();
            for key in stale {
                info!(
                    lease,
                    "ingress: the lease's container stopped; its line ends"
                );
                state.remove(key);
            }
        }
    }
}

/// Whether `found` is the container `id`, listening at `address` on `port`.
fn is(found: &RunningContainer, port: u16, id: &str, address: &str) -> bool {
    found.id == id
        && found
            .address
            .parse::<IpAddr>()
            .is_ok_and(|ip| address.parse() == Ok(SocketAddr::new(ip, port)))
}

/// One frame from the relay.
enum Request {
    Check(Check),
    Answer(AnswerRequest),
    Statement(StatementRequest),
    /// An op this Agent does not know, or a malformed request, answered with its id.
    Unknown(u64),
}

/// The relay's next request, or `None` once the link is of no more use: a broken frame or a
/// length the link does not accept.
async fn next_request(from: &mut OwnedReadHalf) -> Option<Request> {
    let mut length = [0; 4];
    from.read_exact(&mut length).await.ok()?;
    let length = usize::try_from(u32::from_be_bytes(length)).ok()?;
    if length == 0 || length > MAX_RELAY_FRAME {
        return None;
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).await.ok()?;
    let (op, id) = envelope(&body)?;
    Some(match op.as_str() {
        "check" => match parse_check(&body) {
            Some(check) => Request::Check(check),
            None => Request::Unknown(id),
        },
        "answer" => match parse_answer(&body) {
            Some(req) => Request::Answer(req),
            None => Request::Unknown(id),
        },
        "statement" => match parse_statement(&body) {
            Some(req) => Request::Statement(req),
            None => Request::Unknown(id),
        },
        _ => Request::Unknown(id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_wire::RelayLine;

    /// What runs, set by the test. `None`: the read fails.
    #[derive(Default)]
    struct Runs(Mutex<Option<Option<RunningContainer>>>);

    impl Runs {
        fn set(&self, runs: Option<Option<RunningContainer>>) {
            *self.0.lock().unwrap() = runs;
        }
    }

    #[async_trait::async_trait]
    impl RunningContainers for Runs {
        async fn running(&self, _lease: u64) -> Result<Option<RunningContainer>, String> {
            let runs = self.0.lock().unwrap().clone();
            runs.ok_or_else(|| "no Docker".to_owned())
        }
    }

    fn container() -> RunningContainer {
        RunningContainer {
            name: "w".into(),
            id: "c-9".into(),
            address: "10.88.0.5".into(),
        }
    }

    /// Two leases on one relay link: each has its own endpoint, and withdrawing one gateway's line
    /// of one lease leaves the other lease's endpoint in place.
    #[tokio::test]
    async fn two_leases_keep_their_own_endpoints_when_one_is_withdrawn() {
        let setup = setup(me());
        let _relay = dial(&setup).await;
        setup.link.set(line(1, 7)).unwrap();
        setup.link.set(line(2, 8)).unwrap();
        assert!(setup.link.endpoint(1).is_some(), "lease 1 has no endpoint");
        assert!(setup.link.endpoint(2).is_some(), "lease 2 has no endpoint");
        setup.link.remove(1, [7; 32]);
        assert_eq!(
            setup.link.endpoint(1),
            None,
            "a withdrawn lease keeps an endpoint"
        );
        assert!(
            setup.link.endpoint(2).is_some(),
            "withdrawing lease 1 took lease 2's endpoint"
        );
    }

    fn line(lease: u64, gateway: u8) -> RelayLine {
        RelayLine {
            lease,
            host_port: "203.0.113.7:20443".into(),
            container: "10.88.0.5:8080".into(),
            container_id: "c-9".into(),
            container_port: 8080,
            genesis: [1; 32],
            provider: [2; 32],
            gateway: [gateway; 32],
            gateway_key: [4; 32],
            digest: [5; 32],
            expires: now() + 3600,
        }
    }

    struct Setup {
        link: RelayLink,
        runs: Arc<Runs>,
        path: std::path::PathBuf,
        _folder: tempfile::TempDir,
    }

    fn me() -> u32 {
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    fn setup(relay_uid: u32) -> Setup {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("ingress").join("relay.sock");
        let runs = Arc::new(Runs::default());
        runs.set(Some(Some(container())));
        let containers = Arc::clone(&runs) as Arc<dyn RunningContainers>;
        let link = RelayLink::listen(&path, relay_uid, containers).unwrap();
        Setup {
            link,
            runs,
            path,
            _folder: folder,
        }
    }

    async fn dial(setup: &Setup) -> UnixStream {
        let stream = UnixStream::connect(&setup.path).await.unwrap();
        for _ in 0..200 {
            if setup.link.connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        stream
    }

    /// The next frame's JSON, or `None` when the Agent closed the link.
    async fn frame(from: &mut UnixStream) -> Option<serde_json::Value> {
        let read = async {
            let mut length = [0; 4];
            from.read_exact(&mut length).await.ok()?;
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            from.read_exact(&mut body).await.ok()?;
            serde_json::from_slice(&body).ok()
        };
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("a frame or the end")
    }

    async fn ask(relay: &mut UnixStream, id: u64, address: &str) -> bool {
        let body = serde_json::json!({
            "op": "check", "id": id, "lease": 9, "container_id": "c-9", "container_addr": address,
        })
        .to_string();
        let mut bytes = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(body.as_bytes());
        relay.write_all(&bytes).await.unwrap();
        let answer = frame(relay).await.expect("an answer");
        assert_eq!(
            (answer["op"].as_str(), answer["id"].as_u64()),
            (Some("checked"), Some(id))
        );
        answer["ok"].as_bool().unwrap()
    }

    /// A relay that stops reading loses its link, and nothing queued for it is written after.
    #[tokio::test]
    async fn a_link_that_ends_sends_nothing_more() {
        let setup = setup(me());
        let mut relay = dial(&setup).await;
        let lines = u64::try_from(QUEUE).unwrap() + 1;
        for lease in 0..lines {
            setup.link.set(line(lease, 7)).unwrap();
        }
        assert!(!setup.link.connected(), "the queue overflowed");
        let mut read = 0;
        while frame(&mut relay).await.is_some() {
            read += 1;
        }
        assert!(read < QUEUE, "{read} frames were still written");

        // The next relay is given the whole table, however large.
        let mut relay = dial(&setup).await;
        for _ in 0..lines {
            assert_eq!(frame(&mut relay).await.unwrap()["op"], "set");
        }
    }

    #[tokio::test]
    async fn a_closed_table_ends_every_line_and_takes_none() {
        let setup = setup(me());
        setup.link.set(line(9, 7)).unwrap();
        let mut relay = dial(&setup).await;
        assert_eq!(frame(&mut relay).await.unwrap()["op"], "set");
        assert_eq!(setup.link.leases(), BTreeSet::from([9]));

        setup.link.set_closed(true);
        assert_eq!(frame(&mut relay).await.unwrap()["op"], "remove");
        setup.link.set(line(9, 7)).unwrap();
        assert!(setup.link.leases().is_empty());
        assert_eq!(setup.link.endpoint(9), None);

        setup.link.set_closed(false);
        setup.link.set(line(9, 7)).unwrap();
        assert_eq!(frame(&mut relay).await.unwrap()["op"], "set");
    }

    #[tokio::test]
    async fn a_line_can_be_given_an_earlier_end_and_never_a_later_one() {
        let setup = setup(me());
        let held = line(9, 7);
        setup.link.set(held.clone()).unwrap();
        let mut relay = dial(&setup).await;
        frame(&mut relay).await.unwrap();
        let end = held.expires - 600;
        setup.link.end_by(9, [7; 32], end).unwrap();
        let sent = frame(&mut relay).await.unwrap();
        assert_eq!(sent["op"], "set");
        assert_eq!(sent["line"]["expires"], end);
        // The same end, a later one and a line that is not held send nothing.
        setup.link.end_by(9, [7; 32], end).unwrap();
        setup.link.end_by(9, [7; 32], held.expires).unwrap();
        setup.link.end_by(9, [8; 32], end).unwrap();
        setup.link.remove(9, [7; 32]);
        assert_eq!(frame(&mut relay).await.unwrap()["op"], "remove");
    }

    #[tokio::test]
    async fn a_new_link_gets_the_whole_table_then_only_changes() {
        let setup = setup(me());
        let held = line(9, 7);
        setup.link.set(held.clone()).unwrap();
        setup.link.set(line(9, 8)).unwrap();
        assert_eq!(setup.link.endpoint(9), None, "no relay holds it yet");

        let mut relay = dial(&setup).await;
        for _ in 0..2 {
            assert_eq!(frame(&mut relay).await.unwrap()["op"], "set");
        }
        assert_eq!(
            setup.link.endpoint(9),
            Some(("203.0.113.7:20443".to_owned(), 8080))
        );
        // A line already held is not sent again: the next frame is the removal. The same line, not
        // a new one: its expiry follows the clock, and a second may have passed.
        setup.link.set(held).unwrap();
        setup.link.remove(9, [7; 32]);
        let next = frame(&mut relay).await.unwrap();
        assert_eq!(next["op"], "remove");
        assert_eq!(next["gateway"], hex::encode([7u8; 32]));

        // The relay goes; the next one is given what is held now.
        drop(relay);
        for _ in 0..200 {
            if !setup.link.connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(setup.link.endpoint(9), None);
        let mut again = dial(&setup).await;
        let only = frame(&mut again).await.unwrap();
        assert_eq!(only["line"]["gateway"], hex::encode([8u8; 32]));
    }

    /// A lease that ends takes every one of its lines and none of another lease's (the old
    /// lease-end test, which removed each held line and released the port).
    #[tokio::test]
    async fn a_lease_that_ends_takes_each_of_its_lines_and_no_other() {
        let setup = setup(me());
        setup.link.set(line(9, 7)).unwrap();
        setup.link.set(line(9, 8)).unwrap();
        setup.link.set(line(10, 7)).unwrap();
        let mut relay = dial(&setup).await;
        for _ in 0..3 {
            frame(&mut relay).await.unwrap();
        }
        setup.link.remove_lease(9);
        let mut gateways = BTreeSet::new();
        for _ in 0..2 {
            let f = frame(&mut relay).await.unwrap();
            assert_eq!(f["op"], "remove");
            assert_eq!(f["lease"], 9);
            gateways.insert(f["gateway"].as_str().unwrap().to_owned());
        }
        assert_eq!(
            gateways,
            BTreeSet::from([hex::encode([7u8; 32]), hex::encode([8u8; 32])])
        );
        assert_eq!(setup.link.leases(), BTreeSet::from([10]));
        assert_eq!(setup.link.endpoint(9), None);
    }

    #[tokio::test]
    async fn a_second_relay_is_refused_and_another_user_too() {
        let setup = setup(me());
        setup.link.set(line(9, 7)).unwrap();
        let mut first = dial(&setup).await;
        frame(&mut first).await.unwrap();
        let mut second = UnixStream::connect(&setup.path).await.unwrap();
        assert_eq!(frame(&mut second).await, None);
        setup.link.remove_lease(9);
        assert_eq!(frame(&mut first).await.unwrap()["op"], "remove");

        let other = self::setup(me() + 1);
        other.link.set(line(9, 7)).unwrap();
        let mut stranger = UnixStream::connect(&other.path).await.unwrap();
        assert_eq!(frame(&mut stranger).await, None);
        assert!(!other.link.connected());
    }

    /// Point 8: an op this Agent does not know is answered ok: false with its id, and the link stays open.
    #[tokio::test]
    async fn an_unknown_op_is_answered_and_the_link_stays_open() {
        let setup = setup(me());
        setup.link.set(line(9, 7)).unwrap();
        let mut relay = dial(&setup).await;
        frame(&mut relay).await.unwrap();
        let body = serde_json::json!({"op": "bogus", "id": 5}).to_string();
        let mut bytes = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(body.as_bytes());
        relay.write_all(&bytes).await.unwrap();
        let answer = frame(&mut relay)
            .await
            .expect("an answer to the unknown op");
        assert_eq!(
            (
                answer["op"].as_str(),
                answer["id"].as_u64(),
                answer["ok"].as_bool()
            ),
            (Some("answered"), Some(5), Some(false))
        );
        assert!(
            ask(&mut relay, 6, "10.88.0.5:8080").await,
            "the link stayed open"
        );
    }

    /// A slow answerer: the chain read and the signature take longer than a check may.
    struct SlowAnswer;

    #[async_trait::async_trait]
    impl ChallengeAnswerer for SlowAnswer {
        async fn answer(
            &self,
            _lease: u64,
            _host_port: &str,
            _gateway: [u8; 32],
            _expires: u64,
            _msg: &[u8],
            _sig: &[u8; 64],
        ) -> Option<Vec<u8>> {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Some(vec![1, 2, 3])
        }
    }

    /// A check is answered in time while a challenge is being signed: the answer runs on its own task.
    #[tokio::test]
    async fn a_check_is_answered_while_a_challenge_is_being_signed() {
        let setup = setup(me());
        setup.link.set(line(9, 7)).unwrap();
        setup.link.set_answerer(Arc::new(SlowAnswer));
        let mut relay = dial(&setup).await;
        frame(&mut relay).await.unwrap();
        let body = serde_json::json!({
            "op": "answer", "id": 7, "lease": 9,
            "gateway": "05".repeat(32), "expires": 1_800_000_000u64,
            "msg": "09".repeat(10), "sig": "07".repeat(64),
        })
        .to_string();
        let mut bytes = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(body.as_bytes());
        relay.write_all(&bytes).await.unwrap();
        let started = std::time::Instant::now();
        assert!(ask(&mut relay, 8, "10.88.0.5:8080").await);
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "the check waited for the signature"
        );
        let answer = frame(&mut relay).await.expect("the challenge answer");
        assert_eq!(
            (
                answer["op"].as_str(),
                answer["id"].as_u64(),
                answer["ok"].as_bool(),
                answer["answer"].as_str()
            ),
            (Some("answered"), Some(7), Some(true), Some("010203"))
        );
    }

    #[tokio::test]
    async fn a_check_is_answered_from_what_runs_now() {
        let setup = setup(me());
        setup.link.set(line(9, 7)).unwrap();
        let mut relay = dial(&setup).await;
        frame(&mut relay).await.unwrap();
        assert!(ask(&mut relay, 1, "10.88.0.5:8080").await);
        assert!(
            !ask(&mut relay, 2, "10.88.0.6:8080").await,
            "not the line's"
        );
        setup.runs.set(None);
        assert!(!ask(&mut relay, 3, "10.88.0.5:8080").await, "a failed read");
    }

    #[tokio::test]
    async fn a_stopped_container_ends_its_lines() {
        let setup = setup(me());
        setup.link.set(line(9, 7)).unwrap();
        let mut relay = dial(&setup).await;
        frame(&mut relay).await.unwrap();
        // A failed read keeps the line.
        setup.runs.set(None);
        setup.link.close_stopped().await;
        assert!(setup.link.endpoint(9).is_some());
        setup.runs.set(Some(None));
        assert_eq!(frame(&mut relay).await.unwrap()["op"], "remove");
        assert_eq!(setup.link.endpoint(9), None);
    }

    #[tokio::test]
    async fn the_folder_and_the_socket_are_for_the_relays_group_and_no_one_else() {
        let setup = setup(me());
        let folder = std::fs::metadata(setup.path.parent().unwrap()).unwrap();
        let socket = std::fs::metadata(&setup.path).unwrap();
        assert_eq!(folder.permissions().mode() & 0o777, 0o710);
        assert_eq!(socket.permissions().mode() & 0o777, 0o660);
        assert_eq!(socket.gid(), folder.gid());
    }

    #[tokio::test]
    async fn a_folder_others_can_enter_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        for mode in [0o755, 0o750, 0o770, 0o711] {
            std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let runs = Arc::new(Runs::default());
            assert!(
                RelayLink::listen(&folder.path().join("relay.sock"), me(), runs).is_err(),
                "{mode:o}"
            );
        }
    }
}
