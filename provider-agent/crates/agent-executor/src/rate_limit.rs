//! ADR-025 §3: host-side rate-limit enforcement, a fourth quota
//! alongside the memory/CPU/PID quotas `DockerExecutor::deployment`
//! already builds into `ContainerSpec`. Docker's `HostConfig` has no
//! bandwidth field (confirmed against `bollard::models::HostConfig`, see
//! the ADR's Verification section), so this applies Linux `tc` rules
//! directly to the *host* side of the workload's veth pair -- the same
//! interface `bandwidth.rs` already resolves via `resolve_veth_name`,
//! reused here rather than re-derived.
//!
//! Two separate limits, both at the workload's `egress_mbps`:
//!
//! - **What the workload sends (the egress limit).** What the container
//!   sends arrives on the host side's *ingress*, so a policer there drops
//!   what goes over the rate (ADR-025, amendment on ingress policing).
//! - **What the workload receives.** A token-bucket-filter (`tbf`) root
//!   qdisc shapes what the host side transmits, which is what the container
//!   receives.
//!
//! A VM's tap is the same: the host receives there what the VM sends.
//!
//! Teardown: no separate cleanup call. A `tc qdisc` is kernel state
//! scoped to the interface it is attached to, not to the Agent process --
//! when Docker tears down a container's network sandbox (which already
//! happens on `docker stop`, not only on removal, for the default bridge
//! network driver this Agent uses), the veth pair is destroyed, and
//! destroying either end of a veth pair -- along with every qdisc
//! attached to it -- is atomic kernel behavior, not something a
//! coordinating process can observe a window to leak. This is the same
//! conclusion `DockerExecutor::stop`'s existing veth-free teardown already
//! assumes for `bandwidth.rs`'s counters (which likewise go away with the
//! interface); nothing about attaching a qdisc changes that.
//!
//! Testability: running real `tc` needs `CAP_NET_ADMIN` and a real veth,
//! neither available in an ordinary test run. `CommandRunner` is the same
//! seam `control-plane/internal/wireguard.CommandBackend` uses on the Go
//! side for the same reason (an injectable "run this privileged command"
//! function tests can fake) -- `RateLimiter::apply`'s tests exercise the
//! exact `tc` invocations (program, args, target interface, rate) against
//! a `FakeCommandRunner`, never a real interface. One test,
//! `a_workload_cannot_send_faster_than_its_egress_limit`, measures a real
//! veth pair; it needs root and skips without it.

use crate::bandwidth::resolve_veth_name;
use crate::ExecutorError;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;

/// Runs an external command and returns its captured output. The real
/// implementation (`SystemCommandRunner`) shells out via
/// `std::process::Command`; tests substitute a fake that records
/// invocations and returns canned output, without needing `CAP_NET_ADMIN`
/// or a real interface.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<Output>;
}

/// The real, privileged `CommandRunner` -- shells out via
/// `std::process::Command`, exactly like `wireguard.go`'s
/// `NewCommandBackend` default `Runner`.
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<Output> {
        std::process::Command::new(program).args(args).output()
    }
}

/// Token-bucket-filter burst size, bytes. A fixed, bounded constant
/// (matching the ADR's "burst <bounded>" wording) rather than a per-
/// workload setting -- there is no product requirement yet for
/// operator/workload control over burst tolerance, and a fixed value
/// avoids a second unbounded input into a privileged `tc` invocation.
/// 32 KiB is `tc`'s own commonly documented default for `tbf` at
/// moderate rates -- large enough that a single MTU-sized packet always
/// fits in one token-bucket refill, small enough to bound queueing delay.
const TBF_BURST_BYTES: u32 = 32 * 1024;

/// Token-bucket-filter maximum queueing latency before a packet is
/// dropped rather than delayed. Fixed and bounded for the same reason as
/// `TBF_BURST_BYTES` above.
const TBF_LATENCY_MS: u32 = 50;

/// The policer's burst, as the time the bucket takes to refill at the
/// configured rate. A policer drops instead of queueing, and a TCP sender
/// that loses the end of a window waits at least 200 ms (Linux's minimum
/// retransmission timeout) before it sends again. A bucket that holds less
/// than that wait loses the time for good: measured, 100 ms gave about half
/// of the configured rate and 250 ms gave the rate.
const POLICE_BURST_MS: u64 = 250;

/// The smallest policer burst, bytes. The host side can receive one
/// segmentation-offload packet of up to 64 KiB, and a bucket smaller than
/// a packet never lets it through.
const POLICE_MIN_BURST_BYTES: u64 = 128 * 1024;

/// The largest packet the policer accepts, bytes. Without it `tc` assumes
/// 2 KiB, and some kernels then drop every segmentation-offload packet.
const POLICE_MTU_BYTES: u32 = 65_535;

/// Applies (or reports a failure applying) the rate ceilings to a
/// workload's veth pair.
pub struct RateLimiter {
    runner: Arc<dyn CommandRunner>,
}

impl RateLimiter {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    /// Resolves `container_pid`'s host-side veth (via
    /// `bandwidth::resolve_veth_name`) and puts both limits on it. Callers
    /// must not invoke this with `egress_mbps <= 0` -- that means "no
    /// reservation declared," which is "apply no rule," not "apply a
    /// zero-rate rule" (checked by the caller, `DockerExecutor::deploy`,
    /// not re-validated here, matching how `deployment()` is the single
    /// validation point for the other three quotas).
    pub fn apply(
        &self,
        sys_root: &Path,
        container_pid: i64,
        egress_mbps: i32,
    ) -> Result<(), ExecutorError> {
        let veth = resolve_veth_name(sys_root, container_pid)?;
        self.apply_to_interface(&veth, egress_mbps)
    }

    /// The same enforcement `apply` performs,
    /// against an interface name the caller already knows directly rather
    /// than one that needs PID-based veth resolution first. ADR-033 §5's
    /// tap-device networking path (`vm::tap`) calls this directly: a VM's
    /// tap device name is chosen by this Agent itself at creation time
    /// (`vm::tap::tap_device_name`), not discovered after the fact the
    /// way a container's veth peer is via `resolve_veth_name`.
    pub fn apply_to_interface(&self, iface: &str, egress_mbps: i32) -> Result<(), ExecutorError> {
        // What the workload sends comes first: it is the limit the API names.
        // The two limits are independent: a kernel without the police action
        // still gets the other one. Any failure is an error, so the caller
        // retries the whole set, and every command can be repeated.
        let sends = self
            .run_tc(iface, &ingress_qdisc_args(iface))
            .and_then(|()| self.run_tc(iface, &police_args(iface, egress_mbps)));
        let receives = self.run_tc(iface, &tbf_args(iface, egress_mbps));
        sends.and(receives)
    }

    /// Whether the policer and the root tbf are both on `iface` now, at `egress_mbps`, read back from tc.
    /// A read that fails is an error: it is never taken for a missing limit, or for a present one.
    pub fn is_applied(&self, iface: &str, egress_mbps: i32) -> Result<bool, ExecutorError> {
        let want = format!("rate {}", printed_rate(egress_mbps));
        let filters = self.read_tc(
            iface,
            &["-s", "filter", "show", "dev", iface, "parent", "ffff:"],
        )?;
        let qdiscs = self.read_tc(iface, &["-s", "qdisc", "show", "dev", iface])?;
        Ok(filters.contains("police")
            && filters.contains(&want)
            && qdiscs.contains("tbf")
            && qdiscs.contains(&want))
    }

    fn read_tc(&self, iface: &str, args: &[&str]) -> Result<String, ExecutorError> {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        let output = self
            .runner
            .run("tc", &args)
            .map_err(|error| ExecutorError::Engine(format!("run tc: {error}")))?;
        if !output.status.success() {
            return Err(ExecutorError::Engine(format!(
                "tc {} {} on {iface} failed (status {}): {}",
                args[0],
                args[1],
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn run_tc(&self, iface: &str, args: &[String]) -> Result<(), ExecutorError> {
        let output = self
            .runner
            .run("tc", args)
            .map_err(|error| ExecutorError::Engine(format!("run tc: {error}")))?;
        if !output.status.success() {
            return Err(ExecutorError::Engine(format!(
                "tc {} {} on {iface} failed (status {}): {}",
                args[0],
                args[1],
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }
}

/// A rate as `tc` prints it: in the largest unit that keeps it whole, so 1000 Mbit is "1Gbit" and
/// 1500 Mbit stays "1500Mbit".
fn printed_rate(mbps: i32) -> String {
    let (mut rate, mut unit) = (mbps, "Mbit");
    for larger in ["Gbit", "Tbit"] {
        if rate < 1000 || rate % 1000 != 0 {
            break;
        }
        (rate, unit) = (rate / 1000, larger);
    }
    format!("{rate}{unit}")
}

/// The hook that sees what the host side receives. `replace`, so that a
/// repeated call succeeds (see `tbf_args`).
fn ingress_qdisc_args(iface: &str) -> Vec<String> {
    [
        "qdisc", "replace", "dev", iface, "handle", "ffff:", "ingress",
    ]
    .map(str::to_string)
    .to_vec()
}

/// The policer: every packet, dropped once it goes over the rate. The fixed
/// `pref` and `handle` make a repeated call replace this filter instead of
/// adding a second one.
fn police_args(iface: &str, egress_mbps: i32) -> Vec<String> {
    let rate = format!("{egress_mbps}mbit");
    let burst = police_burst_bytes(egress_mbps).to_string();
    let mtu = POLICE_MTU_BYTES.to_string();
    [
        "filter", "replace", "dev", iface, "parent", "ffff:", "protocol", "all", "pref", "1",
        "handle", "800::1", "u32", "match", "u32", "0", "0", "police", "rate", &rate, "burst",
        &burst, "mtu", &mtu, "drop", "flowid", ":1",
    ]
    .map(str::to_string)
    .to_vec()
}

/// `POLICE_BURST_MS` at the rate, at least `POLICE_MIN_BURST_BYTES`, and at
/// most what `tc` can take (32 bits). The Control Plane reports this figure:
/// `egressBurstKbps` in `openstackapi/neutron/qos.go` must match.
fn police_burst_bytes(egress_mbps: i32) -> u64 {
    // 1 Mbit/s is 125 bytes per millisecond.
    (u64::from(egress_mbps.max(0).unsigned_abs()) * 125 * POLICE_BURST_MS)
        .clamp(POLICE_MIN_BURST_BYTES, u64::from(u32::MAX))
}

fn tbf_args(veth: &str, egress_mbps: i32) -> Vec<String> {
    vec![
        "qdisc".to_string(),
        // `replace`, not `add`: an `add` fails with "Exclusivity flag on,
        // cannot modify" if a root qdisc is already attached to this
        // veth -- which a retried `deploy()` (e.g. Agent restart between
        // a successful `tc` call and the phase being persisted `Running`)
        // would hit re-invoking this against the same still-live
        // interface. `replace` is the standard idempotent form: applies
        // the rule if absent, atomically updates it if present, matching
        // the same "safe to call again" property `create`/`start`
        // already have for the other three quotas via Docker's own
        // idempotent container API.
        "replace".to_string(),
        "dev".to_string(),
        veth.to_string(),
        "root".to_string(),
        "tbf".to_string(),
        "rate".to_string(),
        format!("{egress_mbps}mbit"),
        "burst".to_string(),
        TBF_BURST_BYTES.to_string(),
        "latency".to_string(),
        format!("{TBF_LATENCY_MS}ms"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::sync::Mutex as StdMutex;

    /// Answers the two read-backs with the text it is given (any other call gets nothing), or fails.
    struct ReadBack {
        filters: String,
        qdiscs: String,
        fail: bool,
    }

    impl CommandRunner for ReadBack {
        fn run(&self, _program: &str, args: &[String]) -> std::io::Result<Output> {
            let text = if args.iter().any(|arg| arg == "filter") {
                &self.filters
            } else {
                &self.qdiscs
            };
            Ok(Output {
                status: ExitStatus::from_raw(if self.fail { 256 } else { 0 }),
                stdout: text.as_bytes().to_vec(),
                stderr: b"Cannot find device".to_vec(),
            })
        }
    }

    const POLICER: &str =
        "filter protocol all pref 1 u32 chain 0 fh 800::1 order 2048 action order 1: \
        police 0x1 rate 50Mbit burst 6250Kb mtu 2Kb action drop overhead 0b";
    const ROOT_TBF: &str = "qdisc tbf 8001: root refcnt 2 rate 50Mbit burst 15Kb lat 50ms";

    #[test]
    fn a_limit_counts_as_applied_only_with_the_policer_and_the_root_tbf_at_this_rate() {
        let limiter = |filters: &str, qdiscs: &str| {
            RateLimiter::new(Arc::new(ReadBack {
                filters: filters.to_string(),
                qdiscs: qdiscs.to_string(),
                fail: false,
            }))
        };
        assert!(limiter(POLICER, ROOT_TBF)
            .is_applied("veth0", 50)
            .expect("read"));
        assert!(
            !limiter(POLICER, ROOT_TBF)
                .is_applied("veth0", 100)
                .expect("read"),
            "another rate is not this limit"
        );
        assert!(
            !limiter("", ROOT_TBF).is_applied("veth0", 50).expect("read"),
            "no policer is a missing limit"
        );
        assert!(
            !limiter(POLICER, "qdisc noqueue 0: root refcnt 2")
                .is_applied("veth0", 50)
                .expect("read"),
            "no root tbf is a missing limit"
        );
        let at = |rate: &str| {
            let printed = format!("rate {rate}");
            limiter(
                &POLICER.replace("rate 50Mbit", &printed),
                &ROOT_TBF.replace("rate 50Mbit", &printed),
            )
        };
        for (mbps, printed) in [
            (1, "1Mbit"),
            (999, "999Mbit"),
            (1000, "1Gbit"),
            (1500, "1500Mbit"),
            (10_000, "10Gbit"),
        ] {
            assert!(
                at(printed).is_applied("veth0", mbps).expect("read"),
                "tc prints {mbps} Mbit as {printed}"
            );
        }
        assert!(!at("1Gbit").is_applied("veth0", 1).expect("read"));
    }

    #[test]
    fn a_read_that_fails_is_an_error_not_a_missing_limit() {
        let limiter = RateLimiter::new(Arc::new(ReadBack {
            filters: String::new(),
            qdiscs: String::new(),
            fail: true,
        }));
        assert!(limiter.is_applied("veth0", 50).is_err());
    }

    #[derive(Default)]
    struct FakeCommandRunner {
        invocations: StdMutex<Vec<(String, Vec<String>)>>,
        outcome: StdMutex<Option<Result<i32, String>>>,
    }

    impl FakeCommandRunner {
        fn succeeding() -> Self {
            Self {
                invocations: StdMutex::new(Vec::new()),
                outcome: StdMutex::new(Some(Ok(0))),
            }
        }

        fn failing(exit_code: i32, stderr: &str) -> Self {
            Self {
                invocations: StdMutex::new(Vec::new()),
                outcome: StdMutex::new(Some(Err(format!("{exit_code}\x00{stderr}")))),
            }
        }
    }

    impl CommandRunner for FakeCommandRunner {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<Output> {
            self.invocations
                .lock()
                .expect("invocations lock")
                .push((program.to_string(), args.to_vec()));
            match self
                .outcome
                .lock()
                .expect("outcome lock")
                .as_ref()
                .expect("configured outcome")
            {
                Ok(code) => Ok(Output {
                    status: ExitStatus::from_raw(*code << 8),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                }),
                Err(encoded) => {
                    let (code, stderr) = encoded.split_once('\x00').expect("encoded failure");
                    Ok(Output {
                        status: ExitStatus::from_raw(code.parse::<i32>().expect("exit code") << 8),
                        stdout: Vec::new(),
                        stderr: stderr.as_bytes().to_vec(),
                    })
                }
            }
        }
    }

    fn write(path: &Path, contents: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        std::fs::write(path, contents).expect("write fixture file");
    }

    fn fixture_root_with_veth(directory: &std::path::Path, veth: &str) {
        write(
            &directory.join("proc/4242/root/sys/class/net/eth0/iflink"),
            "17\n",
        );
        write(
            &directory.join("sys/class/net").join(veth).join("ifindex"),
            "17\n",
        );
    }

    /// The three `tc` commands that put both limits on `iface`.
    fn both_limits(iface: &str, mbps: i32, burst: u64) -> Vec<(String, Vec<String>)> {
        [
            format!("qdisc replace dev {iface} handle ffff: ingress"),
            format!(
                "filter replace dev {iface} parent ffff: protocol all pref 1 handle 800::1 \
                 u32 match u32 0 0 police rate {mbps}mbit burst {burst} mtu 65535 drop flowid :1"
            ),
            format!("qdisc replace dev {iface} root tbf rate {mbps}mbit burst 32768 latency 50ms"),
        ]
        .iter()
        .map(|line| {
            let args = line.split_whitespace().map(str::to_string).collect();
            ("tc".to_string(), args)
        })
        .collect()
    }

    #[test]
    fn the_policer_burst_is_a_quarter_second_of_the_rate_within_bounds() {
        assert_eq!(police_burst_bytes(100), 3_125_000);
        assert_eq!(police_burst_bytes(10_000), 312_500_000);
        // Never below one 64 KiB packet, never above what tc can take.
        assert_eq!(police_burst_bytes(1), 131_072);
        assert_eq!(police_burst_bytes(i32::MAX), u64::from(u32::MAX));
    }

    // Stopping a workload runs no tc command: the rules go away with the
    // interface. That holds only while every command is scoped to it (no
    // second device, no shared action), and repeats only while each replaces.
    #[test]
    fn every_command_names_only_the_workloads_interface_and_can_be_repeated() {
        let runner = Arc::new(FakeCommandRunner::succeeding());
        RateLimiter::new(runner.clone())
            .apply_to_interface("veth-one", 10)
            .expect("apply");

        for (_, args) in runner.invocations.lock().expect("invocations lock").iter() {
            assert!(matches!(args[0].as_str(), "qdisc" | "filter"), "{args:?}");
            assert_eq!(args[1..4], ["replace", "dev", "veth-one"]);
            assert_eq!(args.iter().filter(|arg| *arg == "dev").count(), 1);
        }
    }

    #[test]
    fn apply_issues_the_correct_tc_commands_for_the_resolved_interface_and_rate() {
        let directory = tempfile::tempdir().expect("temp dir");
        fixture_root_with_veth(directory.path(), "veth-abc123");
        let runner = Arc::new(FakeCommandRunner::succeeding());
        let limiter = RateLimiter::new(runner.clone());

        limiter
            .apply(directory.path(), 4242, 100)
            .expect("apply rate limit");

        let invocations = runner.invocations.lock().expect("invocations lock");
        assert_eq!(*invocations, both_limits("veth-abc123", 100, 3_125_000));
    }

    #[test]
    fn apply_uses_the_exact_requested_rate_not_a_rounded_or_default_one() {
        let directory = tempfile::tempdir().expect("temp dir");
        fixture_root_with_veth(directory.path(), "veth-xyz");
        let runner = Arc::new(FakeCommandRunner::succeeding());
        let limiter = RateLimiter::new(runner.clone());

        limiter
            .apply(directory.path(), 4242, 7)
            .expect("apply rate limit");

        let invocations = runner.invocations.lock().expect("invocations lock");
        assert_eq!(*invocations, both_limits("veth-xyz", 7, 218_750));
    }

    #[test]
    fn apply_fails_when_veth_cannot_be_resolved_and_never_shells_out() {
        let directory = tempfile::tempdir().expect("temp dir");
        let runner = Arc::new(FakeCommandRunner::succeeding());
        let limiter = RateLimiter::new(runner.clone());

        let result = limiter.apply(directory.path(), 9999, 100);

        assert!(result.is_err());
        assert!(
            runner
                .invocations
                .lock()
                .expect("invocations lock")
                .is_empty(),
            "tc must not be invoked when veth resolution fails"
        );
    }

    #[test]
    fn apply_surfaces_a_nonzero_tc_exit_as_an_error() {
        let directory = tempfile::tempdir().expect("temp dir");
        fixture_root_with_veth(directory.path(), "veth-abc123");
        let runner = Arc::new(FakeCommandRunner::failing(
            2,
            "RTNETLINK answers: Permission denied",
        ));
        let limiter = RateLimiter::new(runner);

        let result = limiter.apply(directory.path(), 4242, 100);

        let error = result.expect_err("nonzero tc exit must surface as an error");
        assert!(error.to_string().contains("Permission denied"));
    }

    // Congestion-test-adjacent coverage (ADR-025 §5): two workloads
    // sharing one provider's link only holds one workload's reservation
    // if each workload's *own* veth gets its *own* independent rate --
    // this asserts `apply` never reuses another workload's target
    // interface or rate across calls with the same RateLimiter.
    #[test]
    fn apply_targets_each_workloads_own_veth_and_rate_independently() {
        let directory = tempfile::tempdir().expect("temp dir");
        write(
            &directory
                .path()
                .join("proc/100/root/sys/class/net/eth0/iflink"),
            "1\n",
        );
        write(
            &directory.path().join("sys/class/net/veth-a/ifindex"),
            "1\n",
        );
        write(
            &directory
                .path()
                .join("proc/200/root/sys/class/net/eth0/iflink"),
            "2\n",
        );
        write(
            &directory.path().join("sys/class/net/veth-b/ifindex"),
            "2\n",
        );
        let runner = Arc::new(FakeCommandRunner::succeeding());
        let limiter = RateLimiter::new(runner.clone());

        limiter
            .apply(directory.path(), 100, 50)
            .expect("apply workload a");
        limiter
            .apply(directory.path(), 200, 200)
            .expect("apply workload b");

        let invocations = runner.invocations.lock().expect("invocations lock");
        let mut expected = both_limits("veth-a", 50, 1_562_500);
        expected.extend(both_limits("veth-b", 200, 6_250_000));
        assert_eq!(*invocations, expected);
    }

    // --- apply_to_interface (ADR-033 §5): the same tc invocation, against
    // an interface name the caller already knows -- no sys_root/PID
    // resolution fixture needed, unlike `apply`'s tests above.

    #[test]
    fn apply_to_interface_issues_the_same_tc_commands_apply_does() {
        let runner = Arc::new(FakeCommandRunner::succeeding());
        let limiter = RateLimiter::new(runner.clone());

        limiter
            .apply_to_interface("oivmabcd1234", 100)
            .expect("apply_to_interface");

        let invocations = runner.invocations.lock().expect("invocations lock");
        assert_eq!(*invocations, both_limits("oivmabcd1234", 100, 3_125_000));
    }

    #[test]
    fn apply_to_interface_never_attempts_any_pid_based_resolution() {
        // No sys_root fixture exists anywhere for this call -- if
        // apply_to_interface tried to resolve a veth via a PID the way
        // `apply` does, this would fail before tc is ever invoked.
        let runner = Arc::new(FakeCommandRunner::succeeding());
        let limiter = RateLimiter::new(runner.clone());

        limiter
            .apply_to_interface("oivmdeadbeef", 7)
            .expect("apply_to_interface must not need any veth/PID resolution");

        let invocations = runner.invocations.lock().expect("invocations lock");
        assert_eq!(*invocations, both_limits("oivmdeadbeef", 7, 218_750));
    }

    #[test]
    fn apply_to_interface_surfaces_a_nonzero_tc_exit_as_an_error() {
        let runner = Arc::new(FakeCommandRunner::failing(
            2,
            "RTNETLINK answers: Permission denied",
        ));
        let limiter = RateLimiter::new(runner.clone());

        let result = limiter.apply_to_interface("oivmabcd1234", 100);

        let error = result.expect_err("nonzero tc exit must surface as an error");
        assert!(error.to_string().contains("Permission denied"));
        // The limit on what the workload receives is still tried.
        let invocations = runner.invocations.lock().expect("invocations lock");
        assert!(invocations
            .last()
            .expect("a command")
            .1
            .contains(&"tbf".to_string()));
    }

    // --- The real kernel. ---

    /// A veth pair with one end in its own network namespace, as Docker
    /// makes for a container. Dropping it removes both.
    struct VethPair {
        namespace: String,
        host: String,
    }

    const HOST_ADDRESS: &str = "198.18.77.1";

    fn run(program: &str, args: &str) -> Result<String, String> {
        let output = std::process::Command::new(program)
            .args(args.split_whitespace())
            .output()
            .map_err(|error| format!("{program}: {error}"))?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr).into_owned();
            return Err(format!("{program} {args}: {error}"));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    impl VethPair {
        fn create() -> Result<Self, String> {
            let id = std::process::id();
            let pair = Self {
                namespace: format!("oirate{id}"),
                host: format!("oirh{id}"),
            };
            let (namespace, host) = (&pair.namespace, &pair.host);
            run("ip", &format!("netns add {namespace}"))?;
            run(
                "ip",
                &format!("link add {host} type veth peer name eth0 netns {namespace}"),
            )?;
            run("ip", &format!("addr add {HOST_ADDRESS}/30 dev {host}"))?;
            run("ip", &format!("link set {host} up"))?;
            run(
                "ip",
                &format!("-n {namespace} addr add 198.18.77.2/30 dev eth0"),
            )?;
            run("ip", &format!("-n {namespace} link set eth0 up"))?;
            Ok(pair)
        }

        /// What one TCP connection from inside the namespace delivers to the
        /// host, Mbit/s of payload, over 5 s after a 2 s warm-up (the warm-up
        /// spends the policer's burst).
        fn sent_mbps(&self) -> f64 {
            use std::io::{Read, Write};
            use std::net::{TcpListener, TcpStream};
            use std::os::fd::AsRawFd;
            use std::time::{Duration, Instant};

            let listener = TcpListener::bind((HOST_ADDRESS, 0)).expect("listen");
            let address = listener.local_addr().expect("address");
            let namespace =
                std::fs::File::open(format!("/run/netns/{}", self.namespace)).expect("namespace");
            let sender = std::thread::spawn(move || {
                // SAFETY: a valid descriptor; it moves only this thread.
                let moved = unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) };
                assert_eq!(moved, 0, "setns: {}", std::io::Error::last_os_error());
                let mut stream =
                    TcpStream::connect_timeout(&address, Duration::from_secs(10)).expect("connect");
                let block = vec![0u8; 64 * 1024];
                // Ends when the receiver closes the connection.
                while stream.write_all(&block).is_ok() {}
            });
            listener.set_nonblocking(true).expect("nonblocking");
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("the namespace did not connect: {error}"),
                }
            };
            stream.set_nonblocking(false).expect("blocking");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("read timeout");
            let mut buffer = vec![0u8; 256 * 1024];
            let mut receive_for = |time: Duration| {
                let (start, mut bytes) = (Instant::now(), 0);
                while start.elapsed() < time {
                    bytes += stream.read(&mut buffer).expect("receive");
                }
                bytes as f64 * 8.0 / start.elapsed().as_secs_f64() / 1e6
            };
            receive_for(Duration::from_secs(2));
            let rate = receive_for(Duration::from_secs(5));
            drop(stream);
            sender.join().expect("sender");
            rate
        }
    }

    impl Drop for VethPair {
        fn drop(&mut self) {
            let _ = run("ip", &format!("link del {}", self.host));
            let _ = run("ip", &format!("netns del {}", self.namespace));
        }
    }

    /// Needs root, `ip`, `tc` and a kernel with the police action. Without
    /// them it says why and returns; `OPENINFRA_REQUIRE_NETNS_TESTS=1` turns
    /// that skip into a failure, for a runner that must have run it.
    #[test]
    fn a_workload_cannot_send_faster_than_its_egress_limit() {
        const LIMIT_MBPS: i32 = 50;
        const TOLERANCE: f64 = 0.10;
        let skip = |reason: &str| {
            assert!(
                std::env::var_os("OPENINFRA_REQUIRE_NETNS_TESTS").is_none(),
                "this test must run here, but: {reason}"
            );
            eprintln!("skipped: the egress limit was not measured: {reason}");
        };
        // SAFETY: no arguments, cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return skip("not root");
        }
        for tool in ["ip", "tc"] {
            if let Err(error) = run(tool, "-V") {
                return skip(&error);
            }
        }
        let pair = match VethPair::create() {
            Ok(pair) => pair,
            Err(error) => return skip(&error),
        };
        // Asked in the test's own namespace, so nothing is left on the host.
        if let Err(error) = run(
            "ip",
            &format!(
                "netns exec {} tc actions add action police rate 1mbit burst 64k drop",
                pair.namespace
            ),
        ) {
            return skip(&format!("no police action in this kernel: {error}"));
        }

        let limit = f64::from(LIMIT_MBPS);
        let unlimited = pair.sent_mbps();
        println!("measured without a limit: {unlimited:.1} Mbit/s");
        assert!(
            unlimited > limit * 4.0,
            "the link must be far faster than the limit to prove anything: {unlimited:.1} Mbit/s"
        );

        let limiter = RateLimiter::new(Arc::new(SystemCommandRunner));
        limiter
            .apply_to_interface(&pair.host, LIMIT_MBPS * 2)
            .expect("apply");
        // A repeated call replaces the rate; it does not add a second policer.
        limiter
            .apply_to_interface(&pair.host, LIMIT_MBPS)
            .expect("apply again");
        let limited = pair.sent_mbps();
        println!("measured with a {LIMIT_MBPS} Mbit/s limit: {limited:.1} Mbit/s");
        assert!(
            (limited - limit).abs() <= limit * TOLERANCE,
            "sent {limited:.1} Mbit/s, not within 10% of {LIMIT_MBPS}"
        );
        let filters = run("tc", &format!("filter show dev {} parent ffff:", pair.host))
            .expect("show filters");
        assert_eq!(filters.matches("police").count(), 1, "{filters}");

        // Stop: the interface goes away, and the rules with it.
        run("ip", &format!("link del {}", pair.host)).expect("remove the pair");
        run("ip", &format!("link add {} type veth", pair.host)).expect("same name again");
        let left = run("tc", &format!("qdisc show dev {}", pair.host)).expect("show qdiscs");
        assert!(
            !left.contains("ingress") && !left.contains("tbf"),
            "rules outlived the interface: {left}"
        );
    }
}
