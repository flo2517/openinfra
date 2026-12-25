// ADR-076 §4 / ADR-058 §5.3: write fence for a replicated resource. Off by default
// (see `EpochGateConfig`). Pure logic; the caller supplies finalized reads and a monotonic clock.
//! Write fence for a replicated resource (ADR-076 §4, ADR-058 §5.3, §5.6).
//!
//! The Agent may accept a write only when it holds a finalized epoch record
//! that names it as the writer, read recently enough, and not older than the
//! last one it verified. Everything here is pure logic: the caller supplies
//! finalized reads and a *monotonic* clock in milliseconds, so wall-clock
//! jumps cannot extend or revive a fence.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No finalized epoch has been verified since start-up. Covers a restart
    /// in the middle of a handover: nothing is carried over from before.
    NoVerifiedEpoch,
    /// The verified record names another writer for the current epoch.
    NotWriter,
    /// The last verified read is older than the allowed staleness, or the
    /// monotonic clock went backwards.
    Stale,
    /// A finalized read reported an epoch lower than one already verified.
    EpochRegressed { verified: u32, offered: u32 },
    /// A finalized read reported a block height lower than one already seen.
    FinalityRegressed { verified: u64, offered: u64 },
    /// The epoch changed between the start of a write and its acknowledgement.
    EpochChangedDuringWrite { started: u32, now: u32 },
    /// Two finalized reads name different writers for the same epoch. The chain cannot finalize
    /// two records for one epoch, so the source is inconsistent and nothing is accepted from it.
    ConflictingWriter { epoch: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation<A> {
    pub epoch: u32,
    pub writer: A,
    /// Height of the finalized block the read was served at.
    pub finalized_height: u64,
}

#[derive(Debug, Clone)]
pub struct EpochFence<A> {
    me: A,
    max_staleness_ms: u64,
    /// The last accepted finalized observation, and the monotonic time at which the finalized
    /// height last advanced. A read that repeats the height does not restart the staleness clock,
    /// so a stopped chain or a node cut off from the network makes the writer stale.
    verified: Option<(Observation<A>, u64)>,
}

impl<A: Eq + Clone> EpochFence<A> {
    pub fn new(me: A, max_staleness_ms: u64) -> Self {
        Self {
            me,
            max_staleness_ms,
            verified: None,
        }
    }

    /// Record a successful finalized read taken at monotonic time `now_ms`.
    /// A read older than what is already verified is refused and changes nothing.
    pub fn observe(&mut self, obs: Observation<A>, now_ms: u64) -> Result<(), Refusal> {
        let Some((prev, prev_at)) = &self.verified else {
            self.verified = Some((obs, now_ms));
            return Ok(());
        };
        if obs.epoch < prev.epoch {
            return Err(Refusal::EpochRegressed {
                verified: prev.epoch,
                offered: obs.epoch,
            });
        }
        if obs.finalized_height < prev.finalized_height {
            return Err(Refusal::FinalityRegressed {
                verified: prev.finalized_height,
                offered: obs.finalized_height,
            });
        }
        if obs.epoch == prev.epoch && obs.writer != prev.writer {
            return Err(Refusal::ConflictingWriter { epoch: obs.epoch });
        }
        // Only a higher finalized height proves the chain is moving. A repeated height keeps the
        // time of the last advance, so the staleness bound still applies.
        let advanced_at = if obs.finalized_height > prev.finalized_height {
            now_ms
        } else {
            *prev_at
        };
        self.verified = Some((obs, advanced_at));
        Ok(())
    }

    /// Decide whether a write may start now. Returns the epoch the write belongs to.
    pub fn check_write(&self, now_ms: u64) -> Result<u32, Refusal> {
        let (obs, read_at) = self.verified.as_ref().ok_or(Refusal::NoVerifiedEpoch)?;
        // A clock that went backwards is treated as stale, never as fresh.
        if now_ms < *read_at || now_ms - read_at > self.max_staleness_ms {
            return Err(Refusal::Stale);
        }
        if obs.writer != self.me {
            return Err(Refusal::NotWriter);
        }
        Ok(obs.epoch)
    }

    /// Call before acknowledging a write that started in `started_epoch`.
    /// The write is acknowledged only if the fence still allows writes in the same epoch.
    pub fn confirm_ack(&self, started_epoch: u32, now_ms: u64) -> Result<(), Refusal> {
        let now = self.check_write(now_ms)?;
        if now != started_epoch {
            return Err(Refusal::EpochChangedDuringWrite {
                started: started_epoch,
                now,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u64 = 1;
    const B: u64 = 2;
    const MAX: u64 = 10_000;

    fn obs(epoch: u32, writer: u64, height: u64) -> Observation<u64> {
        Observation {
            epoch,
            writer,
            finalized_height: height,
        }
    }

    #[test]
    fn fresh_fence_refuses_until_a_finalized_read() {
        let f = EpochFence::new(A, MAX);
        assert_eq!(f.check_write(0), Err(Refusal::NoVerifiedEpoch));
    }

    #[test]
    fn writer_is_allowed_while_fresh() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 100), 0).unwrap();
        assert_eq!(f.check_write(MAX), Ok(2));
    }

    #[test]
    fn partition_past_staleness_refuses_writes() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 100), 0).unwrap();
        // Reads keep failing: no observe call. After the window, the fence refuses.
        assert_eq!(f.check_write(MAX + 1), Err(Refusal::Stale));
    }

    #[test]
    fn clock_jump_backwards_is_stale_not_fresh() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 100), 5_000).unwrap();
        // A monotonic clock cannot go backwards; if the caller feeds an earlier
        // value, the fence must refuse rather than saturate to "fresh".
        assert_eq!(f.check_write(4_000), Err(Refusal::Stale));
    }

    #[test]
    fn restart_mid_handover_starts_empty() {
        let mut before = EpochFence::new(A, MAX);
        before.observe(obs(2, A, 100), 0).unwrap();
        // Process restarts: a new fence holds nothing from before.
        let after = EpochFence::<u64>::new(A, MAX);
        assert_eq!(after.check_write(1), Err(Refusal::NoVerifiedEpoch));
    }

    #[test]
    fn handover_seen_after_restart_fences_the_old_writer() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 100), 0).unwrap();
        // A finalized handover to B is read: A must stop at once.
        f.observe(obs(3, B, 120), 1).unwrap();
        assert_eq!(f.check_write(2), Err(Refusal::NotWriter));
    }

    #[test]
    fn two_agents_only_the_named_writer_passes() {
        let mut a = EpochFence::new(A, MAX);
        let mut b = EpochFence::new(B, MAX);
        a.observe(obs(2, A, 100), 0).unwrap();
        b.observe(obs(2, A, 100), 0).unwrap();
        assert_eq!(a.check_write(1), Ok(2));
        assert_eq!(b.check_write(1), Err(Refusal::NotWriter));
    }

    #[test]
    fn stale_epoch_replayed_by_rpc_is_refused_and_changes_nothing() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(3, A, 120), 0).unwrap();
        assert_eq!(
            f.observe(obs(2, B, 100), 1),
            Err(Refusal::EpochRegressed {
                verified: 3,
                offered: 2
            })
        );
        assert_eq!(f.check_write(2), Ok(3));
    }

    #[test]
    fn finality_going_backwards_is_refused() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 120), 0).unwrap();
        assert_eq!(
            f.observe(obs(2, A, 100), 1),
            Err(Refusal::FinalityRegressed {
                verified: 120,
                offered: 100
            })
        );
    }

    #[test]
    fn epoch_change_during_write_blocks_the_ack() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 100), 0).unwrap();
        let started = f.check_write(1).unwrap();
        // Between start and ack, the epoch moves to one A does not write in.
        f.observe(obs(3, A, 110), 2).unwrap();
        assert_eq!(
            f.confirm_ack(started, 3),
            Err(Refusal::EpochChangedDuringWrite { started: 2, now: 3 })
        );
    }

    #[test]
    fn ack_is_allowed_when_epoch_and_freshness_hold() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 100), 0).unwrap();
        let started = f.check_write(1).unwrap();
        assert_eq!(f.confirm_ack(started, 2), Ok(()));
    }

    #[test]
    fn ack_refused_after_partition_even_for_the_same_epoch() {
        let mut f = EpochFence::new(A, MAX);
        f.observe(obs(2, A, 100), 0).unwrap();
        let started = f.check_write(1).unwrap();
        assert_eq!(f.confirm_ack(started, MAX + 5), Err(Refusal::Stale));
    }
}

/// Switch for the write gate. Off by default: with `enabled = false` the gate
/// allows every write and consults nothing, exactly as before this module existed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EpochGateConfig {
    pub enabled: bool,
}

/// Gate a write through the fence when the gate is enabled.
/// Returns `Ok(None)` when disabled, and `Ok(Some(epoch))` when the fence allows it.
pub fn gate_write<A: Eq + Clone>(
    cfg: EpochGateConfig,
    fence: &EpochFence<A>,
    now_ms: u64,
) -> Result<Option<u32>, Refusal> {
    if !cfg.enabled {
        return Ok(None);
    }
    fence.check_write(now_ms).map(Some)
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    #[test]
    fn disabled_gate_allows_writes_without_any_read() {
        let fence = EpochFence::new(1u64, 10_000);
        assert_eq!(gate_write(EpochGateConfig::default(), &fence, 0), Ok(None));
    }

    #[test]
    fn enabled_gate_refuses_without_a_verified_epoch() {
        let fence = EpochFence::new(1u64, 10_000);
        let cfg = EpochGateConfig { enabled: true };
        assert_eq!(gate_write(cfg, &fence, 0), Err(Refusal::NoVerifiedEpoch));
    }
}

#[cfg(test)]
mod staleness_and_conflict_tests {
    use super::*;

    fn read(epoch: u32, writer: &str, height: u64) -> Observation<String> {
        Observation {
            epoch,
            writer: writer.to_string(),
            finalized_height: height,
        }
    }

    #[test]
    fn repeated_reads_at_one_height_do_not_keep_the_writer_fresh() {
        // ADR-058 §5.6: a stopped chain must make the writer stale.
        let mut f = EpochFence::new("agent-a".to_string(), 10_000);
        f.observe(read(1, "agent-a", 100), 0).unwrap();
        for t in (1_000..=3_600_000).step_by(1_000) {
            f.observe(read(1, "agent-a", 100), t).unwrap();
        }
        assert_eq!(f.check_write(3_600_000), Err(Refusal::Stale));
    }

    #[test]
    fn an_advancing_height_keeps_the_writer_fresh() {
        let mut f = EpochFence::new("agent-a".to_string(), 10_000);
        for (height, t) in (0..20u64).map(|i| (100 + i, i * 5_000)) {
            f.observe(read(1, "agent-a", height), t).unwrap();
            assert_eq!(f.check_write(t), Ok(1));
        }
    }

    #[test]
    fn the_same_epoch_with_another_writer_is_refused_and_changes_nothing() {
        let mut f = EpochFence::new("agent-a".to_string(), 10_000);
        f.observe(read(4, "agent-a", 100), 0).unwrap();
        assert_eq!(
            f.observe(read(4, "agent-b", 101), 1),
            Err(Refusal::ConflictingWriter { epoch: 4 })
        );
        assert_eq!(f.check_write(1), Ok(4));
    }
}
