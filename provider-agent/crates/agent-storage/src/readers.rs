//! The connections of keys that are no tenant, let in to read under a grant
//! (ADR-068 Amendment 1). Anyone can make such a key, so their places are few,
//! and the oldest connection that has shown no valid grant yields its place to a
//! new one. What keeps a flood from doing that to a reader before its first call
//! is the number of new places an address and a network get in a window.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep};

/// Live connections of all readers, of one key, from one source (an IPv4
/// address or an IPv6 /64) and from one network (an IPv4 address or an IPv6
/// /48, often one site's, though a host may put several customers in one).
pub const MAX_READER_CONNECTIONS: usize = 16;
pub const MAX_CONNECTIONS_PER_READER: usize = 2;
pub const MAX_READER_CONNECTIONS_PER_SOURCE: usize = 4;
pub const MAX_READER_CONNECTIONS_PER_NETWORK: usize = 8;
/// What a refused reader gets to receive the refusal before it is cut off.
const LAST_WORD: Duration = Duration::from_secs(1);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The network of a source: the /48 of an IPv6 one, else the source itself.
fn network_of(source: IpAddr) -> IpAddr {
    match source {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 80))),
        v4 => v4,
    }
}

/// What the service and the connection of one reader share.
#[derive(Debug)]
pub(crate) struct ReaderState {
    granted: AtomicBool,
    refused: AtomicBool,
    /// When a valid grant last got something.
    served: Mutex<Instant>,
    /// Tells the connection to close after a delay.
    close: Mutex<Option<oneshot::Sender<Duration>>>,
}

impl ReaderState {
    /// A grant verified and was within its allowance.
    pub(crate) fn granted(&self) {
        *lock(&self.served) = Instant::now();
        self.granted.store(true, Ordering::Release);
    }

    /// A grant no honest reader sends: no other is looked at, and the
    /// connection ends.
    pub(crate) fn refuse(&self) {
        self.refused.store(true, Ordering::Release);
        self.close(LAST_WORD);
    }

    pub(crate) fn is_refused(&self) -> bool {
        self.refused.load(Ordering::Acquire)
    }

    fn close(&self, after: Duration) {
        if let Some(close) = lock(&self.close).take() {
            let _ = close.send(after);
        }
    }
}

struct Slot {
    key: [u8; 32],
    source: IpAddr,
    state: Arc<ReaderState>,
}

#[derive(Default)]
struct Slots {
    next: u64,
    /// By order of arrival.
    open: BTreeMap<u64, Slot>,
    /// The places given in the last window, oldest first.
    admitted: VecDeque<(Instant, IpAddr)>,
}

/// The places of the reader connections.
pub(crate) struct Readers {
    slots: Mutex<Slots>,
    /// How long a new connection has to show a grant.
    grace: Duration,
    /// How long a connection stays after a grant last got something.
    idle: Duration,
    /// The time over which new places are counted.
    window: Duration,
}

impl Readers {
    pub(crate) fn new(grace: Duration, idle: Duration, window: Duration) -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::default(),
            grace,
            idle,
            window,
        })
    }

    /// Takes a place. When a bound is reached, the oldest connection under it
    /// that has shown no valid grant gives way; if all have, there is no place.
    /// A source and a network also take only as many new places in a window as
    /// they may hold.
    pub(crate) fn admit(self: &Arc<Self>, key: [u8; 32], source: IpAddr) -> Option<Watch> {
        let mut slots = lock(&self.slots);
        let now = Instant::now();
        while slots
            .admitted
            .front()
            .is_some_and(|(at, _)| now - *at >= self.window)
        {
            slots.admitted.pop_front();
        }
        let network = network_of(source);
        let (mut of_source, mut of_network) = (0, 0);
        for (_, from) in &slots.admitted {
            of_source += usize::from(*from == source);
            of_network += usize::from(network_of(*from) == network);
        }
        if of_source >= MAX_READER_CONNECTIONS_PER_SOURCE
            || of_network >= MAX_READER_CONNECTIONS_PER_NETWORK
        {
            return None;
        }
        loop {
            let count = |counts: &dyn Fn(&Slot) -> bool| {
                slots.open.values().filter(|slot| counts(slot)).count()
            };
            let under: &dyn Fn(&Slot) -> bool = if count(&|slot| slot.key == key)
                >= MAX_CONNECTIONS_PER_READER
            {
                &|slot| slot.key == key
            } else if count(&|slot| slot.source == source) >= MAX_READER_CONNECTIONS_PER_SOURCE {
                &|slot| slot.source == source
            } else if count(&|slot| network_of(slot.source) == network)
                >= MAX_READER_CONNECTIONS_PER_NETWORK
            {
                &|slot| network_of(slot.source) == network
            } else if slots.open.len() >= MAX_READER_CONNECTIONS {
                &|_| true
            } else {
                break;
            };
            let oldest = slots
                .open
                .iter()
                .find(|(_, slot)| under(slot) && !slot.state.granted.load(Ordering::Acquire))
                .map(|(id, _)| *id)?;
            if let Some(evicted) = slots.open.remove(&oldest) {
                evicted.state.close(Duration::ZERO);
            }
        }
        let (close, closing) = oneshot::channel();
        let state = Arc::new(ReaderState {
            granted: AtomicBool::new(false),
            refused: AtomicBool::new(false),
            served: Mutex::new(Instant::now()),
            close: Mutex::new(Some(close)),
        });
        let id = slots.next;
        slots.next += 1;
        slots.admitted.push_back((now, source));
        slots.open.insert(
            id,
            Slot {
                key,
                source,
                state: Arc::clone(&state),
            },
        );
        Some(Watch {
            readers: Arc::clone(self),
            id,
            state,
            closing: Some(closing),
            timer: Box::pin(tokio::time::sleep(self.grace)),
            told: false,
        })
    }
}

/// A reader connection's place, and when it ends.
pub(crate) struct Watch {
    readers: Arc<Readers>,
    id: u64,
    state: Arc<ReaderState>,
    closing: Option<oneshot::Receiver<Duration>>,
    timer: Pin<Box<Sleep>>,
    /// Set once the connection is to close, whatever it shows.
    told: bool,
}

impl Watch {
    pub(crate) fn state(&self) -> Arc<ReaderState> {
        Arc::clone(&self.state)
    }

    /// Ready, with why, when the connection must close. Registers the waker, so
    /// that a silent connection is woken.
    pub(crate) fn poll_closed(&mut self, context: &mut Context<'_>) -> Poll<io::Error> {
        if let Some(closing) = self.closing.as_mut() {
            if let Poll::Ready(after) = Pin::new(closing).poll(context) {
                self.closing = None;
                self.told = true;
                let at = Instant::now() + after.unwrap_or_default();
                let at = at.min(self.timer.deadline());
                self.timer.as_mut().reset(at);
            }
        }
        while self.timer.as_mut().poll(context).is_ready() {
            let until = *lock(&self.state.served) + self.readers.idle;
            if !self.told && self.state.granted.load(Ordering::Acquire) && until > Instant::now() {
                self.timer.as_mut().reset(until);
                continue;
            }
            return Poll::Ready(io::Error::new(
                io::ErrorKind::TimedOut,
                "the reader connection is closed",
            ));
        }
        Poll::Pending
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        lock(&self.readers.slots).open.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    fn closed(watch: &mut Watch) -> bool {
        let waker = std::task::Waker::noop();
        watch
            .poll_closed(&mut Context::from_waker(waker))
            .is_ready()
    }

    fn readers() -> Arc<Readers> {
        Readers::new(
            Duration::from_secs(5),
            Duration::from_secs(60),
            Duration::from_secs(4),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_newcomer_takes_the_place_of_the_oldest_that_showed_nothing() {
        let readers = readers();
        // Sixteen strangers from four sources fill the places.
        let mut held: Vec<Watch> = (0..16u8)
            .map(|n| readers.admit([n; 32], source(n / 4)).unwrap())
            .collect();
        held[0].state().granted();
        let _newcomer = readers.admit([100; 32], source(100)).unwrap();
        // The first has shown a grant: the second gave way.
        assert!(!closed(&mut held[0]));
        assert!(closed(&mut held[1]));
        assert!(!closed(&mut held[2]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_flood_from_many_sources_does_not_keep_a_reader_out() {
        let readers = readers();
        // Sixteen sources, one new connection a second each.
        let mut strangers = Vec::new();
        for n in 0..16u8 {
            strangers.push(readers.admit([n; 32], source(n)).unwrap());
        }
        for round in 0..20u8 {
            tokio::time::advance(Duration::from_secs(1)).await;
            let mut reader = readers.admit([200; 32], source(200 + round % 8)).unwrap();
            // Fifteen newcomers later it still has its place, so as long to
            // show its grant.
            for n in 0..15u8 {
                strangers.push(readers.admit([n; 32], source(n)).unwrap());
                assert!(!closed(&mut reader));
            }
            strangers.drain(..strangers.len().saturating_sub(16));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_sources_of_one_network_share_a_bound() {
        let readers = readers();
        // A /64 each, all in one /48.
        let in_site = |n: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, n, 0, 0, 0, 0));
        let held: Vec<Watch> = (0..8u8)
            .map(|n| readers.admit([n; 32], in_site(n.into())).unwrap())
            .collect();
        assert!(readers.admit([8; 32], in_site(8)).is_none());
        // Another /48 is another network.
        let other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0));
        assert!(readers.admit([9; 32], other).is_some());
        // Past the window, the oldest of the network gives way, not another's.
        tokio::time::advance(Duration::from_secs(4)).await;
        let mut held = held;
        let _newcomer = readers.admit([8; 32], in_site(8)).unwrap();
        assert!(closed(&mut held[0]));
        assert!(!closed(&mut held[1]));
    }

    #[tokio::test(start_paused = true)]
    async fn the_bounds_of_a_key_and_of_a_source_hold() {
        let readers = readers();
        let mut first = readers.admit([1; 32], source(1)).unwrap();
        let mut second = readers.admit([1; 32], source(1)).unwrap();
        let mut third = readers.admit([1; 32], source(2)).unwrap();
        assert!(closed(&mut first));
        assert!(!closed(&mut second) && !closed(&mut third));
        // Once both have shown a grant, the key has no further place.
        second.state().granted();
        third.state().granted();
        assert!(readers.admit([1; 32], source(3)).is_none());
        // A source that only holds granted places gets no more.
        let granted: Vec<Watch> = (10..14u8)
            .map(|n| {
                let watch = readers.admit([n; 32], source(9)).unwrap();
                watch.state().granted();
                watch
            })
            .collect();
        assert!(readers.admit([20; 32], source(9)).is_none());
        drop(granted);
        // Nor any new one before the window has passed, though none is held.
        assert!(readers.admit([20; 32], source(9)).is_none());
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(readers.admit([20; 32], source(9)).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_ends_without_a_grant_after_one_stops_and_after_a_forgery() {
        let readers = readers();
        let mut silent = readers.admit([1; 32], source(1)).unwrap();
        let mut served = readers.admit([2; 32], source(2)).unwrap();
        let mut forger = readers.admit([3; 32], source(3)).unwrap();
        served.state().granted();
        forger.state().granted();
        forger.state().refuse();
        assert!(!closed(&mut silent) && !closed(&mut served) && !closed(&mut forger));

        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(closed(&mut forger));
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(closed(&mut silent));
        assert!(!closed(&mut served));
        served.state().granted();
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(!closed(&mut served));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(closed(&mut served));
    }
}
