//! The real-mailbox round trip. The Agent's driver sends its copies over HTTP to two mailboxes served by
//! the Go code of internal/mailbox, with the snapshot return route on a fake chain. One mailbox is
//! restarted empty, one is off for a round and then back, and the provider rotates its key in between.
//! At the end both mailboxes hold the newest copies, and the tenant's Go client opens them as valid
//! summaries under the snapshot's key.
//!
//! The test needs the compiled Go test binary of internal/mailbox: `go test -c -o <path>
//! ./internal/mailbox`, then OPENINFRA_MAILBOX_INTEROP_BIN=<path>. Without it the test is skipped, so an
//! ordinary `cargo test` run starts no server.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_chain::return_channel::PutAnswer;
use agent_core::composite::{CompositeKeyPair, ParamSet};
use agent_snapshot::dispatch::{Dispatch, LeaseMailboxes, LocalDispatch, MailboxPort, Mailboxes};
use agent_snapshot::driver::{Driver, PassRunner, ReturnSpool, ReturnedPass};
use agent_snapshot::order::SnapshotOrder;
use agent_snapshot::order_loop::LoopSettings;
use agent_snapshot::pass_summary::{PassSummary, CONSISTENCY_CRASH};
use agent_snapshot::return_record::Identity;
use agent_snapshot::seal::{CollectingSink, SealWriter};

const GENESIS: [u8; 32] = [0x41; 32];
const ACCOUNT: [u8; 32] = [0x61; 32];
const VOLUME: [u8; 32] = [0x71; 32];
const SNAPSHOT: [u8; 32] = [0x51; 32];
const DEK: [u8; 32] = [0x11; 32];
const PASS_SALT: [u8; 32] = [0x21; 32];
const TENANT: [u8; 32] = [0x31; 32];
const LEASE: u64 = 4;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ed25519_half(key: &CompositeKeyPair) -> [u8; 32] {
    let public = key.public_key();
    public[..32]
        .try_into()
        .expect("an Ed25519 half is 32 bytes")
}

/// One HTTP request to a mailbox, on its own connection. The response body is read whole, decoding
/// chunked transfer when the server uses it.
fn request(addr: &str, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|e| e.to_string())?;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no end of the response head")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let rest = &raw[split + 4..];
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("no status line")?;
    let chunked = head.lines().any(|line| {
        line.to_ascii_lowercase()
            .starts_with("transfer-encoding: chunked")
    });
    let body = if chunked {
        dechunk(rest)?
    } else {
        rest.to_vec()
    };
    Ok((status, body))
}

fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("no chunk size")?;
        let size_text = std::str::from_utf8(&rest[..eol]).map_err(|e| e.to_string())?;
        let size = usize::from_str_radix(size_text.trim(), 16).map_err(|e| e.to_string())?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("a chunk is cut short".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// A Go mailbox process: the test binary, serving the snapshot return route on a fake chain.
struct Mailbox {
    bin: String,
    addr: String,
    child: Option<Child>,
}

impl Mailbox {
    fn start(bin: &str, listen: &str, present: &[u8; 32]) -> Mailbox {
        let mut child = Command::new(bin)
            .args(["-test.run=^TestMailboxInteropServe$", "-test.timeout=0"])
            .env("OPENINFRA_MAILBOX_INTEROP_SERVE", "1")
            .env("OPENINFRA_INTEROP_LISTEN", listen)
            .env("OPENINFRA_INTEROP_GENESIS", hex(&GENESIS))
            .env("OPENINFRA_INTEROP_ACCOUNT", hex(&ACCOUNT))
            .env("OPENINFRA_INTEROP_PRESENT", hex(present))
            .env("OPENINFRA_INTEROP_LEASE", LEASE.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start the Go mailbox harness");
        let stdout = child.stdout.take().expect("the harness's stdout");
        let mut addr = None;
        for line in BufReader::new(stdout).lines() {
            let line = line.expect("read the harness's output");
            if let Some(found) = line.strip_prefix("listening ") {
                addr = Some(found.to_string());
                break;
            }
        }
        Mailbox {
            bin: bin.to_string(),
            addr: addr.expect("the harness reports its address"),
            child: Some(child),
        }
    }

    /// Stops the process and starts it again on the same address, with nothing held.
    fn restart(&mut self, present: &[u8; 32]) {
        let (bin, addr) = (self.bin.clone(), self.addr.clone());
        self.stop();
        *self = Mailbox::start(&bin, &addr, present);
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Sets the provider's present key, as the chain would after a rotation.
    fn present(&self, key: &[u8; 32]) {
        let (status, _) = request(&self.addr, "POST", "/control/present", hex(key).as_bytes())
            .expect("the control request");
        assert_eq!(status, 200, "the harness refused the present key");
    }
}

impl Drop for Mailbox {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The mailbox port the Agent's lanes use: a PUT for an entry, a GET for what the mailbox holds. Its
/// answers follow the mapping of the return channel: 200 taken, 409 held, 400/410/413 refused, the rest
/// a wait. While `off` is set the mailbox is not reached, so every answer is a wait.
struct Port {
    addr: String,
    off: AtomicBool,
}

impl Port {
    fn new(addr: &str) -> Arc<Port> {
        Arc::new(Port {
            addr: addr.to_string(),
            off: AtomicBool::new(false),
        })
    }
}

impl MailboxPort for Port {
    fn put(&self, lease: u64, entry: &[u8]) -> PutAnswer {
        if self.off.load(Ordering::SeqCst) {
            return PutAnswer::Later("the mailbox is off".into());
        }
        match request(
            &self.addr,
            "PUT",
            &format!("/snapshot-returns/{lease}"),
            entry,
        ) {
            Ok((200 | 204, _)) => PutAnswer::Taken,
            Ok((409, _)) => PutAnswer::Held,
            Ok((status @ (400 | 410 | 413), _)) => PutAnswer::Refused(status),
            Ok((status, _)) => PutAnswer::Later(format!("HTTP {status}")),
            Err(error) => PutAnswer::Later(error),
        }
    }

    fn held(&self, lease: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
        if self.off.load(Ordering::SeqCst) {
            return Err("the mailbox is off".into());
        }
        match request(
            &self.addr,
            "GET",
            &format!("/snapshot-returns/{lease}/{sequence}"),
            &[],
        )? {
            (200, body) => Ok(Some(body)),
            (404, _) => Ok(None),
            (status, _) => Err(format!("HTTP {status}")),
        }
    }
}

struct Boxes(Vec<(String, Arc<Port>)>);

impl LeaseMailboxes for Boxes {
    fn for_lease(&mut self, _lease: u64) -> Result<Mailboxes, String> {
        Ok(self
            .0
            .iter()
            .map(|(name, port)| (name.clone(), Arc::clone(port) as Arc<dyn MailboxPort>))
            .collect())
    }
}

/// The Agent's spool of sent copies, in memory.
/// Sent copies by (lease, sequence), each with the time it was sent.
type SentCopies = BTreeMap<(u64, u64), (u64, Vec<u8>)>;

#[derive(Default)]
struct Spool(Mutex<SentCopies>);

impl ReturnSpool for Spool {
    fn sent(&self) -> Result<Vec<(u64, u64, u64)>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(&(lease, sequence), &(sent_at, _))| (lease, sequence, sent_at))
            .collect())
    }

    fn load_sent(&self, lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&(lease_id, sequence))
            .map(|(_, bytes)| bytes.clone()))
    }

    fn store_sent(
        &self,
        lease_id: u64,
        sequence: u64,
        sent_at: u64,
        entry: &[u8],
    ) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .insert((lease_id, sequence), (sent_at, entry.to_vec()));
        Ok(())
    }

    fn forget_sent(&self, lease_id: u64, sequence: u64) -> Result<(), String> {
        self.0.lock().unwrap().remove(&(lease_id, sequence));
        Ok(())
    }
}

/// Each pass seals a small stream and returns its summary as the manifest, as the snapshot pass does.
#[derive(Default)]
struct Runner {
    runs: AtomicU64,
}

impl PassRunner for Runner {
    fn fits_inline(&self, _lease_id: u64) -> bool {
        true
    }

    fn run(&self, lease_id: u64) -> Result<ReturnedPass, String> {
        let sequence = self.runs.fetch_add(1, Ordering::SeqCst) + 1;
        let stream = vec![0x5a; 5000];
        let mut sink = CollectingSink { chunks: Vec::new() };
        let mut writer =
            SealWriter::new(&DEK, SNAPSHOT, PASS_SALT, &mut sink).map_err(|e| format!("{e:?}"))?;
        writer.write_all(&stream).map_err(|e| e.to_string())?;
        let summary = writer.finish().map_err(|e| format!("{e:?}"))?;
        let order = SnapshotOrder {
            chain_genesis: GENESIS,
            provider_id: ACCOUNT,
            lease_id,
            volume_id: VOLUME,
            snapshot_id: SNAPSHOT,
            sequence,
            consistency: CONSISTENCY_CRASH,
            expires_at_block: 1 << 30,
            dek_wrapper: Vec::new(),
            tenant_public_key: Vec::new(),
            signature: Vec::new(),
        };
        let manifest = PassSummary::of_pass(&order, &summary)
            .map_err(|e| e.to_string())?
            .encode()
            .map_err(|e| e.to_string())?;
        Ok(ReturnedPass {
            identity: Identity {
                chain_genesis: GENESIS,
                lease_id,
                snapshot_id: SNAPSHOT,
                order_sequence: sequence,
            },
            dek: DEK,
            summary: manifest,
        })
    }
}

fn new_driver<'a>(
    spool: &'a Spool,
    runner: &'a Runner,
    key: &'a CompositeKeyPair,
    mailboxes: Vec<(String, Arc<Port>)>,
    t0: Instant,
) -> Driver<'a> {
    let dispatch: Box<dyn Dispatch + 'a> = Box::new(LocalDispatch::new(Box::new(Boxes(mailboxes))));
    let mut driver = Driver::start(
        true,
        Some(dispatch),
        spool,
        runner,
        key,
        LoopSettings {
            round_period: Duration::from_secs(60),
            min_order_interval: Duration::ZERO,
            size_limit: 1 << 30,
        },
        64 * 1024,
    )
    .expect("the loop starts");
    driver.observe_head(9, t0);
    driver.observe_head(10, t0);
    driver
}

/// One round at `now`, with the head at `head` and the lease running.
fn round(driver: &mut Driver<'_>, head: u64, now: Instant) {
    driver.observe_head(head, now);
    driver
        .round(&[(TENANT, LEASE)], &|_| Some(1 << 30), now)
        .expect("a round");
}

fn held(port: &Port, sequence: u64) -> Vec<u8> {
    port.held(LEASE, sequence)
        .expect("the mailbox answers")
        .unwrap_or_else(|| panic!("the mailbox does not hold sequence {sequence}"))
}

#[test]
fn a_returned_pass_reaches_two_real_mailboxes_across_a_restart_an_outage_and_a_rotation() {
    let Some(bin) = std::env::var_os("OPENINFRA_MAILBOX_INTEROP_BIN") else {
        eprintln!("skipped: set OPENINFRA_MAILBOX_INTEROP_BIN to the compiled Go test binary of internal/mailbox");
        return;
    };
    let bin = bin.to_string_lossy().into_owned();
    let key1 = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
    let key2 = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x44; 64]).unwrap();
    let (present1, present2) = (ed25519_half(&key1), ed25519_half(&key2));

    let mut a = Mailbox::start(&bin, "127.0.0.1:0", &present1);
    let b = Mailbox::start(&bin, "127.0.0.1:0", &present1);
    let port_a = Port::new(&a.addr);
    let port_b = Port::new(&b.addr);
    let mailboxes = || {
        vec![
            ("a".to_string(), Arc::clone(&port_a)),
            ("b".to_string(), Arc::clone(&port_b)),
        ]
    };
    let spool = Spool::default();
    let runner = Runner::default();
    let t0 = Instant::now();
    // More than the check interval apart, so each round checks the copies it sent before.
    let step = Duration::from_secs(700);

    // Round 1: both mailboxes take the first pass.
    let mut d1 = new_driver(&spool, &runner, &key1, mailboxes(), t0);
    round(&mut d1, 11, t0);
    assert_eq!(
        held(&port_a, 1),
        held(&port_b, 1),
        "both mailboxes hold the first pass"
    );

    // Round 2: mailbox a is restarted empty. The check finds the first pass missing there and sends
    // it before the second, so a holds both again.
    a.restart(&present1);
    round(&mut d1, 12, t0 + step);
    assert_eq!(
        held(&port_a, 1),
        held(&port_b, 1),
        "the restarted mailbox holds the first pass again"
    );
    assert_eq!(
        held(&port_a, 2),
        held(&port_b, 2),
        "both hold the second pass"
    );

    // Round 3: mailbox b is off for this round. a takes the third pass; b does not answer.
    port_b.off.store(true, Ordering::SeqCst);
    round(&mut d1, 13, t0 + step * 2);
    assert!(
        port_a.held(LEASE, 3).unwrap().is_some(),
        "a took the third pass"
    );

    // Round 4: b is back. The fourth pass goes out, and b is sent the passes it lacks first.
    port_b.off.store(false, Ordering::SeqCst);
    round(&mut d1, 14, t0 + step * 3);
    for sequence in 2..=4 {
        assert_eq!(
            held(&port_a, sequence),
            held(&port_b, sequence),
            "both hold pass {sequence} after the outage"
        );
    }

    // Round 5: the provider rotates its key. Its copies are sent again under the present key, and each
    // mailbox replaces the copy it holds under the older key.
    drop(d1);
    a.present(&present2);
    b.present(&present2);
    let mut d2 = new_driver(&spool, &runner, &key2, mailboxes(), t0);
    round(&mut d2, 15, t0 + step * 4);
    for sequence in 3..=5 {
        assert_eq!(
            held(&port_a, sequence),
            held(&port_b, sequence),
            "both hold pass {sequence} after the rotation"
        );
    }

    // The tenant's client opens what both mailboxes hold, under the present key, and reads each as a
    // valid summary for the snapshot's identity.
    let urls = format!("http://{},http://{}", a.addr, b.addr);
    let output = Command::new(&bin)
        .args(["-test.run=^TestMailboxInteropOpen$", "-test.v"])
        .env("OPENINFRA_MAILBOX_INTEROP_OPEN", "1")
        .env("OPENINFRA_INTEROP_URLS", urls)
        .env("OPENINFRA_INTEROP_SEQUENCES", "3,4,5")
        .env("OPENINFRA_INTEROP_DEK", hex(&DEK))
        .env("OPENINFRA_INTEROP_GENESIS", hex(&GENESIS))
        .env("OPENINFRA_INTEROP_SNAPSHOT", hex(&SNAPSHOT))
        .env("OPENINFRA_INTEROP_PRESENT", hex(&present2))
        .env("OPENINFRA_INTEROP_LEASE", LEASE.to_string())
        .output()
        .expect("run the Go client");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the Go client did not open the held copies:\n{text}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        text.matches("opened ").count(),
        6,
        "two mailboxes, three passes each:\n{text}"
    );
}
