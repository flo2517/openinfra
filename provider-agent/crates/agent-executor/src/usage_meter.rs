//! Per-workload usage metering for `usage_summary` (#146, ADR-078).
//!
//! Each usage sample is cumulative: CPU time since the container started, and
//! memory held at the moment of the sample. The meter keeps running totals in
//! integer units and bills a period as the difference of cumulative floors:
//!
//! `billed(period) = floor(acc_end / U) - floor(acc_start / U)`
//!
//! with `U` = 1e9 ns per core-second for CPU and `1024*1024*1000` byte-ms per
//! MB-second for RAM (ADR-078). Because a period is billed from floors of one
//! running total, rounding never drifts across periods.
//!
//! Loss is bounded and never upward. The first sample after the Agent starts
//! only sets the baseline, so time before it is not billed. A restart of the
//! container (a counter reset) bills nothing for the interval it spans. A
//! failed sample is not lost: its usage is inside the next successful sample's
//! delta, so it is billed then.

use crate::container_stats::{
    counter_delta, cpu_time_delta, memory_byte_ms, CounterDelta, CpuReading,
};

/// ADR-078 unit for CPU: nanoseconds per core-second.
pub const NANOS_PER_CORE_SECOND: u128 = 1_000_000_000;
/// ADR-078 unit for RAM: byte-milliseconds per MB-second (MB = 1024*1024 bytes).
pub const BYTE_MS_PER_MB_SECOND: u128 = 1024 * 1024 * 1000;

/// What one period adds to the billed counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeriodUsage {
    pub cpu_core_seconds: u64,
    pub ram_mb_seconds: u64,
}

/// MB for network egress is 1024*1024 bytes, the same MB as RAM.
pub const BYTES_PER_MB: u128 = 1024 * 1024;

/// Running state for one workload's egress, from the veth's cumulative byte counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkMeter {
    /// The last cumulative egress reading, to difference against the next one.
    last_egress_total: u64,
    egress_bytes_total: u128,
    mb_billed: u128,
}

/// Records one egress sample and returns the whole MB this interval adds. The first
/// sample sets the baseline. A counter that went backwards means the container restarted
/// between samples: that interval bills 0 and the new reading becomes the baseline.
pub fn observe_egress(previous: Option<NetworkMeter>, egress_total: u64) -> (NetworkMeter, u64) {
    let Some(prev) = previous else {
        return (
            NetworkMeter {
                last_egress_total: egress_total,
                egress_bytes_total: 0,
                mb_billed: 0,
            },
            0,
        );
    };
    match counter_delta(prev.last_egress_total, egress_total) {
        CounterDelta::Advanced(bytes) => {
            let egress_bytes_total = prev.egress_bytes_total + u128::from(bytes);
            let mb_floor = egress_bytes_total / BYTES_PER_MB;
            let mb = interval_units("egress", mb_floor, prev.mb_billed);
            (
                NetworkMeter {
                    last_egress_total: egress_total,
                    egress_bytes_total,
                    mb_billed: mb_floor,
                },
                mb,
            )
        }
        CounterDelta::Reset => (
            NetworkMeter {
                last_egress_total: egress_total,
                ..prev
            },
            0,
        ),
    }
}

/// Running state for one workload, carried from one sample to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageMeter {
    /// Unix seconds of the last sample.
    sampled_at: u64,
    /// The last cumulative CPU reading, to difference against the next one.
    last_cpu_total_ns: u64,
    cpu_ns_total: u128,
    cpu_floor_billed: u128,
    byte_ms_total: u128,
    ram_floor_billed: u128,
}

/// Records one sample. `previous` is `None` for a workload's first sample, which
/// sets the baseline and bills nothing.
pub fn observe(
    previous: Option<UsageMeter>,
    now: u64,
    cpu_total_ns: u64,
    memory_bytes: Option<u64>,
) -> (UsageMeter, PeriodUsage) {
    let Some(prev) = previous else {
        return (
            UsageMeter {
                sampled_at: now,
                last_cpu_total_ns: cpu_total_ns,
                cpu_ns_total: 0,
                cpu_floor_billed: 0,
                byte_ms_total: 0,
                ram_floor_billed: 0,
            },
            PeriodUsage::default(),
        );
    };

    let interval_ms = u128::from(now.saturating_sub(prev.sampled_at)) * 1000;
    let (cpu_add, ram_add) = match cpu_time_delta(
        CpuReading {
            total_ns: prev.last_cpu_total_ns,
        },
        CpuReading {
            total_ns: cpu_total_ns,
        },
    ) {
        CounterDelta::Advanced(delta_ns) => (
            u128::from(delta_ns),
            // No working-set reading means no RAM integral for this interval.
            memory_bytes.map_or(0, |bytes| memory_byte_ms(bytes, interval_ms as u64)),
        ),
        // Restarted between samples: nothing is billed for this interval.
        CounterDelta::Reset => (0, 0),
    };

    let cpu_ns_total = prev.cpu_ns_total.saturating_add(cpu_add);
    let byte_ms_total = prev.byte_ms_total.saturating_add(ram_add);
    let cpu_floor = cpu_ns_total / NANOS_PER_CORE_SECOND;
    let ram_floor = byte_ms_total / BYTE_MS_PER_MB_SECOND;

    let usage = PeriodUsage {
        cpu_core_seconds: interval_units("cpu", cpu_floor, prev.cpu_floor_billed),
        ram_mb_seconds: interval_units("ram", ram_floor, prev.ram_floor_billed),
    };

    (
        UsageMeter {
            // A caller that waited its turn may carry an older time.
            sampled_at: now.max(prev.sampled_at),
            last_cpu_total_ns: cpu_total_ns,
            cpu_ns_total,
            cpu_floor_billed: cpu_floor,
            byte_ms_total,
            ram_floor_billed: ram_floor,
        },
        usage,
    )
}

/// #880 unit for storage: byte-milliseconds per GB-second, with GB = 1024^3 bytes, the
/// MB convention one step up. ADR-078 names no GB; this unit sets the amount billed, so
/// it is for Florian to confirm before the first real bill.
pub const BYTE_MS_PER_GB_SECOND: u128 = 1024 * 1024 * 1024 * 1000;

/// Running storage state for one workload, from the writable layer's samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageMeter {
    /// Unix seconds of the last sample.
    sampled_at: u64,
    /// The start time of the container being measured.
    started_at: String,
    byte_ms_total: u128,
    gb_floor_billed: u128,
}

/// Records one writable-layer sample and returns the whole GB-seconds this interval adds.
/// The layer is taken to hold the size just read over the time since the previous sample,
/// the same convention as RAM. A different start time means the container restarted: the
/// interval bills 0 and the new reading becomes the baseline. A sample with no previous
/// one sets the baseline.
pub fn observe_storage(
    previous: Option<StorageMeter>,
    now: u64,
    reading: &crate::WritableLayer,
) -> (StorageMeter, u64) {
    let Some(prev) = previous.filter(|prev| prev.started_at == reading.started_at) else {
        return (
            StorageMeter {
                sampled_at: now,
                started_at: reading.started_at.clone(),
                byte_ms_total: 0,
                gb_floor_billed: 0,
            },
            0,
        );
    };
    let interval_ms = u128::from(now.saturating_sub(prev.sampled_at)) * 1000;
    let byte_ms_total = prev.byte_ms_total + u128::from(reading.bytes) * interval_ms;
    let gb_floor = byte_ms_total / BYTE_MS_PER_GB_SECOND;
    let gb = interval_units("storage", gb_floor, prev.gb_floor_billed);
    (
        StorageMeter {
            // A caller that waited its turn may carry an older time.
            sampled_at: now.max(prev.sampled_at),
            started_at: prev.started_at,
            byte_ms_total,
            gb_floor_billed: gb_floor,
        },
        gb,
    )
}

/// The units billed for one interval: the growth of the cumulative floor. If the growth
/// does not fit in a u64, bill 0 for the interval and log it. Never bill upward on overflow.
fn interval_units(kind: &str, floor: u128, billed: u128) -> u64 {
    let delta = floor.saturating_sub(billed);
    match u64::try_from(delta) {
        Ok(units) => units,
        Err(_) => {
            tracing::warn!(kind, "usage interval does not fit in u64; billing 0 for it");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND_NS: u64 = 1_000_000_000;
    const MB: u64 = 1024 * 1024;

    #[test]
    fn first_sample_sets_baseline_and_bills_nothing() {
        let (meter, usage) = observe(None, 100, 5 * SECOND_NS, Some(64 * MB));
        assert_eq!(usage, PeriodUsage::default());
        assert_eq!(meter.last_cpu_total_ns, 5 * SECOND_NS);
    }

    #[test]
    fn cpu_bills_whole_core_seconds_between_samples() {
        let (m1, _) = observe(None, 100, 0, Some(0));
        // 2.5 core-seconds of CPU over 10 s: billed 2 whole core-seconds.
        let (_, usage) = observe(Some(m1), 110, SECOND_NS * 5 / 2, Some(0));
        assert_eq!(usage.cpu_core_seconds, 2);
    }

    #[test]
    fn cumulative_floor_does_not_drift_across_periods() {
        // Four periods of 0.5 core-seconds each: the floors give 0,1,1,2 total 2,
        // not the 0 a per-period floor would give.
        let mut meter = observe(None, 0, 0, Some(0)).0;
        let mut billed = 0;
        for period in 1..=4u64 {
            let (next, usage) = observe(Some(meter), period * 10, period * SECOND_NS / 2, Some(0));
            billed += usage.cpu_core_seconds;
            meter = next;
        }
        assert_eq!(billed, 2);
    }

    #[test]
    fn ram_bills_mb_seconds_from_the_later_reading() {
        let (m1, _) = observe(None, 0, 0, Some(0));
        // 100 MB held for 10 s, sampled at the end.
        let (_, usage) = observe(Some(m1), 10, 0, Some(100 * MB));
        assert_eq!(usage.ram_mb_seconds, 1000);
    }

    #[test]
    fn restart_bills_no_cpu_or_ram_for_its_interval() {
        let (m1, _) = observe(None, 0, 50 * SECOND_NS, Some(0));
        // Counter went backwards: the container restarted.
        let (m2, usage) = observe(Some(m1), 10, SECOND_NS, Some(100 * MB));
        assert_eq!(usage, PeriodUsage::default());
        // Billing resumes from the new baseline.
        let (_, usage) = observe(Some(m2), 20, 3 * SECOND_NS, Some(0));
        assert_eq!(usage.cpu_core_seconds, 2);
    }

    #[test]
    fn missing_cache_breakdown_bills_cpu_but_no_ram() {
        let (m1, _) = observe(None, 0, 0, Some(0));
        let (_, usage) = observe(Some(m1), 10, 2 * SECOND_NS, None);
        assert_eq!(usage.cpu_core_seconds, 2);
        assert_eq!(usage.ram_mb_seconds, 0);
    }

    #[test]
    fn a_sample_dated_before_the_last_one_counts_no_memory_twice() {
        let (meter, _) = observe(None, 100, 0, Some(1024 * 1024));
        let (meter, usage) = observe(Some(meter), 160, 0, Some(1024 * 1024));
        assert_eq!(usage.ram_mb_seconds, 60);
        let (meter, usage) = observe(Some(meter), 130, 0, Some(1024 * 1024));
        assert_eq!(usage.ram_mb_seconds, 0);
        let (_, usage) = observe(Some(meter), 170, 0, Some(1024 * 1024));
        assert_eq!(usage.ram_mb_seconds, 10);
    }

    #[test]
    fn a_missed_sample_is_billed_by_the_next_one() {
        let (m1, _) = observe(None, 0, 0, Some(0));
        // The sample at t=10 never happened; t=20 carries the full 3 core-seconds.
        let (_, usage) = observe(Some(m1), 20, 3 * SECOND_NS, Some(0));
        assert_eq!(usage.cpu_core_seconds, 3);
    }

    #[test]
    fn egress_bills_whole_mb_and_carries_the_remainder() {
        let (m0, first) = observe_egress(None, 10 * BYTES_PER_MB as u64);
        assert_eq!(first, 0);
        // Half a MB, then half a MB more: the first interval bills nothing, the second bills 1.
        let half = BYTES_PER_MB as u64 / 2;
        let (m1, a) = observe_egress(Some(m0), 10 * BYTES_PER_MB as u64 + half);
        assert_eq!(a, 0);
        let (_, b) = observe_egress(Some(m1), 10 * BYTES_PER_MB as u64 + 2 * half);
        assert_eq!(b, 1);
    }

    #[test]
    fn a_counter_that_restarts_from_zero_bills_nothing_for_that_interval() {
        let mb = BYTES_PER_MB as u64;
        let (m0, _) = observe_egress(None, 10 * mb);
        let (m1, three) = observe_egress(Some(m0), 13 * mb);
        assert_eq!(three, 3);
        // The container restarted: its counter is back near zero. Nothing is billed for
        // that interval, and the new reading becomes the baseline.
        let (m2, restart) = observe_egress(Some(m1), mb);
        assert_eq!(restart, 0);
        // The next interval after the restart bills only what it actually moved.
        let (_, after) = observe_egress(Some(m2), 3 * mb);
        assert_eq!(after, 2);
    }

    #[test]
    fn an_interval_that_does_not_fit_bills_zero_not_the_maximum() {
        let too_big = u128::from(u64::MAX) + 1;
        assert_eq!(interval_units("cpu", too_big, 0), 0);
        assert_eq!(interval_units("ram", too_big + 7, 7), 0);
    }

    #[test]
    fn an_interval_that_fits_bills_its_growth() {
        assert_eq!(interval_units("cpu", 10, 4), 6);
        assert_eq!(interval_units("cpu", 4, 10), 0);
        assert_eq!(interval_units("ram", u128::from(u64::MAX), 0), u64::MAX);
    }

    fn layer(bytes: u64, started_at: &str) -> crate::WritableLayer {
        crate::WritableLayer {
            bytes,
            started_at: started_at.to_string(),
        }
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn storage_first_sample_sets_baseline_and_bills_nothing() {
        let (meter, gb) = observe_storage(None, 100, &layer(2 * GIB, "start-1"));
        assert_eq!(gb, 0);
        assert_eq!(meter.sampled_at, 100);
    }

    #[test]
    fn storage_bills_gb_seconds_for_the_bytes_held() {
        let (m1, _) = observe_storage(None, 0, &layer(0, "start-1"));
        // 2 GiB held for 10 s, read at the end: 20 GB-seconds.
        let (_, gb) = observe_storage(Some(m1), 10, &layer(2 * GIB, "start-1"));
        assert_eq!(gb, 20);
    }

    #[test]
    fn storage_restart_bills_nothing_for_its_interval() {
        let (m1, _) = observe_storage(None, 0, &layer(GIB, "start-1"));
        let (m2, gb) = observe_storage(Some(m1), 10, &layer(5 * GIB, "start-2"));
        assert_eq!(gb, 0);
        // Billing resumes from the new container's baseline.
        let (_, gb) = observe_storage(Some(m2), 20, &layer(5 * GIB, "start-2"));
        assert_eq!(gb, 50);
    }

    #[test]
    fn storage_does_not_drift_across_periods() {
        // Four periods of half a GiB for one second each: 2 GB-seconds in total, not the
        // 0 a per-period floor would give.
        let mut meter = observe_storage(None, 0, &layer(GIB / 2, "start-1")).0;
        let mut billed = 0;
        for period in 1..=4u64 {
            let (next, gb) = observe_storage(Some(meter), period, &layer(GIB / 2, "start-1"));
            billed += gb;
            meter = next;
        }
        assert_eq!(billed, 2);
    }

    #[test]
    fn an_empty_layer_bills_no_storage() {
        let (m1, _) = observe_storage(None, 0, &layer(0, "start-1"));
        let (_, gb) = observe_storage(Some(m1), 3600, &layer(0, "start-1"));
        assert_eq!(gb, 0);
    }
}
