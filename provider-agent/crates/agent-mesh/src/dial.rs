//! Keeps the mesh from being used to flood someone else. A member can announce
//! any public address as its own and nobody can check it, so what is sent to an
//! address that does not answer is bounded: a short burst, two more after long
//! pauses, then nothing until the address is announced again much later. A
//! node (a provider, whatever leases it holds) also gets only a few different
//! addresses an hour.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// One burst: WireGuard retries a handshake about every five seconds.
pub const DIAL: Duration = Duration::from_secs(30);
/// The pauses after the first and the second burst. There is no third.
const PAUSES: [Duration; 2] = [Duration::from_secs(120), Duration::from_secs(600)];
/// How long an abandoned address stays so, whatever is announced meanwhile.
pub const RETRY_AFTER: Duration = Duration::from_secs(30 * 60);
/// A provider account.
pub type Node = [u8; 32];

/// Different addresses one node can have dialled within `WINDOW`.
pub const MAX_ADDRESSES: usize = 4;
/// Also how long an address must go unused for its history to be forgotten.
const WINDOW: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Copy)]
enum Phase {
    Dialling { burst: usize, since: Instant },
    Paused { burst: usize, until: Instant },
    Abandoned { at: Instant },
}

#[derive(Debug)]
struct Destination {
    phase: Phase,
    used: Instant,
    /// Announced again since it was abandoned.
    renewed: bool,
}

#[derive(Debug, Default)]
pub struct Dialer {
    /// By address, whoever announced it and on whatever port.
    destinations: BTreeMap<IpAddr, Destination>,
    /// By node: the addresses it announced, and when each was first.
    announced: BTreeMap<Node, Vec<(IpAddr, Instant)>>,
    /// Addresses of records past their deadline: when each had its one burst.
    old: BTreeMap<IpAddr, Instant>,
}

impl Dialer {
    /// A record from `node` naming `address` was accepted.
    pub fn announced(&mut self, node: Node, address: IpAddr, now: Instant) {
        let list = self.announced.entry(node).or_default();
        list.retain(|(_, first)| now.duration_since(*first) < WINDOW);
        if !list.iter().any(|(known, _)| *known == address) && list.len() < MAX_ADDRESSES {
            list.push((address, now));
        }
        if let Some(destination) = self.destinations.get_mut(&address) {
            destination.renewed = true;
        }
    }

    /// A handshake came back from `address`: it is a mesh peer's after all.
    pub fn answered(&mut self, address: IpAddr) {
        self.destinations.remove(&address);
    }

    /// Whether to send handshakes to `address`, announced by `node`, for a
    /// peer with no recent one.
    pub fn may_dial(&mut self, node: Node, address: IpAddr, now: Instant) -> bool {
        let listed = self
            .announced
            .get(&node)
            .is_some_and(|list| list.iter().any(|(known, _)| *known == address));
        if !listed {
            return false;
        }
        let destination = self.destinations.entry(address).or_insert(Destination {
            phase: Phase::Dialling {
                burst: 0,
                since: now,
            },
            used: now,
            renewed: false,
        });
        destination.used = now;
        loop {
            match destination.phase {
                Phase::Dialling { burst, since } => {
                    if now.duration_since(since) < DIAL {
                        return true;
                    }
                    destination.phase = match PAUSES.get(burst) {
                        Some(&pause) => Phase::Paused {
                            burst,
                            until: since + DIAL + pause,
                        },
                        None => {
                            destination.renewed = false;
                            Phase::Abandoned { at: since + DIAL }
                        }
                    };
                }
                Phase::Paused { burst, until } => {
                    if now < until {
                        return false;
                    }
                    destination.phase = Phase::Dialling {
                        burst: burst + 1,
                        since: now,
                    };
                }
                Phase::Abandoned { at } => {
                    if !destination.renewed || now.duration_since(at) < RETRY_AFTER {
                        return false;
                    }
                    // One more burst, then abandoned again.
                    destination.phase = Phase::Dialling {
                        burst: PAUSES.len(),
                        since: now,
                    };
                }
            }
        }
    }

    /// Whether to send handshakes to the address of a record past its
    /// deadline: one burst per start of the Agent, never forgotten.
    pub fn may_dial_old(&mut self, address: IpAddr, now: Instant) -> bool {
        let since = *self.old.entry(address).or_insert(now);
        now.duration_since(since) < DIAL
    }

    /// Forgets what has not been used for a long while. A node's count and an
    /// address's history outlast its lease, so leaving and joining again
    /// does not reset them.
    pub fn prune(&mut self, now: Instant) {
        self.destinations
            .retain(|_, d| now.duration_since(d.used) < WINDOW);
        self.announced.retain(|_, list| {
            list.retain(|(_, first)| now.duration_since(*first) < WINDOW);
            !list.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Node = [1; 32];
    const B: Node = [2; 32];

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([93, 184, 216, last])
    }

    /// The seconds at which it dials, asked every five seconds.
    fn dialled(dialer: &mut Dialer, start: Instant, from: u64, to: u64) -> Vec<u64> {
        (from..to)
            .step_by(5)
            .filter(|&s| dialer.may_dial(A, ip(1), start + Duration::from_secs(s)))
            .collect()
    }

    fn burst(from: u64) -> Vec<u64> {
        (from..from + 30).step_by(5).collect()
    }

    #[test]
    fn a_silent_address_gets_three_short_bursts_then_nothing() {
        let start = Instant::now();
        let mut dialer = Dialer::default();
        dialer.announced(A, ip(1), start);
        let expected = [burst(0), burst(150), burst(780)].concat();
        assert_eq!(dialled(&mut dialer, start, 0, 3600), expected);

        // Announcing it again soon changes nothing; much later, one burst.
        dialer.announced(A, ip(1), start + Duration::from_secs(900));
        assert!(dialled(&mut dialer, start, 900, 2400).is_empty());
        dialer.announced(A, ip(1), start + Duration::from_secs(2700));
        assert_eq!(dialled(&mut dialer, start, 2700, 3600), burst(2700));
    }

    #[test]
    fn an_old_records_address_gets_one_burst() {
        let start = Instant::now();
        let mut dialer = Dialer::default();
        let asked = |dialer: &mut Dialer, from: u64| {
            (from..from + 60)
                .step_by(5)
                .filter(|&s| dialer.may_dial_old(ip(1), start + Duration::from_secs(s)))
                .count()
        };
        assert_eq!(asked(&mut dialer, 0), 6);
        dialer.answered(ip(1));
        dialer.prune(start + Duration::from_secs(10_000));
        assert_eq!(asked(&mut dialer, 20_000), 0);
    }

    #[test]
    fn an_address_that_answered_starts_over() {
        let start = Instant::now();
        let mut dialer = Dialer::default();
        dialer.announced(A, ip(1), start);
        dialled(&mut dialer, start, 0, 100);
        dialer.answered(ip(1));
        assert_eq!(dialled(&mut dialer, start, 600, 650), burst(600));
    }

    #[test]
    fn the_budget_is_the_addresss_not_the_announcers() {
        let start = Instant::now();
        let mut dialer = Dialer::default();
        dialer.announced(A, ip(1), start);
        dialled(&mut dialer, start, 0, 900);
        // Another node naming the same target gets nothing more.
        dialer.announced(B, ip(1), start + Duration::from_secs(900));
        assert!(!dialer.may_dial(B, ip(1), start + Duration::from_secs(900)));
    }

    #[test]
    fn a_node_gets_only_a_few_addresses_an_hour() {
        let start = Instant::now();
        let mut dialer = Dialer::default();
        for n in 0..10 {
            dialer.announced(A, ip(n), start);
        }
        let dialled: Vec<u8> = (0..10)
            .filter(|&n| dialer.may_dial(A, ip(n), start))
            .collect();
        assert_eq!(dialled.len(), MAX_ADDRESSES);
        // Never announced by this node, never dialled.
        assert!(!dialer.may_dial(B, ip(1), start));
        let later = start + WINDOW;
        dialer.announced(A, ip(9), later);
        assert!(dialer.may_dial(A, ip(9), later));
        dialer.prune(later + WINDOW);
        assert!(dialer.destinations.is_empty() && dialer.announced.is_empty());
    }
}
