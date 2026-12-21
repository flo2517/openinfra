//! Per-container counter math for #146, as a pure, unwired building block.
//!
//! The Agent reads Docker's cumulative container counters (CPU time, memory
//! usage). This module turns two readings into the deltas and integrals that the
//! usage counters need, with integer arithmetic and no float rounding:
//!
//! - [`cpu_time_delta`]: container CPU time between two readings, in nanoseconds.
//! - [`memory_byte_ms`]: memory held over an interval, as byte-milliseconds.
//!
//! A reading that goes backwards means the container restarted. It is reported as
//! [`CounterDelta::Reset`] rather than a negative or wrapped value, so a restart
//! never inflates or corrupts usage.
//!
//! Not in this slice: reading Docker stats (bollard `Docker::stats`), wiring into
//! `DockerExecutor::usage_summary`, and the choice of rounding for the billed
//! unit. `usage_summary` still returns zero stubs. Changing those billable counters
//! changes ADR-029 evidence, so it needs an accepted decision first.

/// The result of differencing two cumulative readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterDelta {
    /// Counter advanced by this many units.
    Advanced(u64),
    /// Counter went backwards: the container restarted between the readings.
    Reset,
}

/// Cumulative CPU time of a container, in nanoseconds, as Docker reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuReading {
    pub total_ns: u64,
}

/// Difference of two cumulative CPU readings.
pub fn cpu_time_delta(previous: CpuReading, current: CpuReading) -> CounterDelta {
    counter_delta(previous.total_ns, current.total_ns)
}

/// Memory held by a container over one interval, in byte-milliseconds.
///
/// Uses the later reading held for the whole interval, which is the same
/// convention the Agent already uses for its other sampled counters. It is an
/// integer, so no rounding happens until the caller converts units. Saturates
/// at `u128::MAX` rather than wrapping.
pub fn memory_byte_ms(memory_bytes: u64, interval_ms: u64) -> u128 {
    u128::from(memory_bytes).saturating_mul(u128::from(interval_ms))
}

fn counter_delta(previous: u64, current: u64) -> CounterDelta {
    match current.checked_sub(previous) {
        Some(delta) => CounterDelta::Advanced(delta),
        None => CounterDelta::Reset,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_delta_is_the_difference_between_readings() {
        assert_eq!(
            cpu_time_delta(
                CpuReading { total_ns: 1_000 },
                CpuReading { total_ns: 4_500 }
            ),
            CounterDelta::Advanced(3_500)
        );
    }

    #[test]
    fn equal_readings_give_zero_not_reset() {
        assert_eq!(
            cpu_time_delta(CpuReading { total_ns: 7 }, CpuReading { total_ns: 7 }),
            CounterDelta::Advanced(0)
        );
    }

    #[test]
    fn backwards_cpu_reading_is_a_reset_not_a_wrap() {
        assert_eq!(
            cpu_time_delta(CpuReading { total_ns: 9_000 }, CpuReading { total_ns: 10 }),
            CounterDelta::Reset
        );
    }

    #[test]
    fn large_counters_do_not_overflow() {
        assert_eq!(
            cpu_time_delta(
                CpuReading { total_ns: 0 },
                CpuReading { total_ns: u64::MAX }
            ),
            CounterDelta::Advanced(u64::MAX)
        );
    }

    #[test]
    fn memory_integral_is_exact_integer_arithmetic() {
        // 512 MiB held for 10 s.
        assert_eq!(
            memory_byte_ms(512 * 1024 * 1024, 10_000),
            512u128 * 1024 * 1024 * 10_000
        );
    }

    #[test]
    fn memory_integral_saturates_instead_of_wrapping() {
        assert_eq!(
            memory_byte_ms(u64::MAX, u64::MAX),
            u128::from(u64::MAX) * u128::from(u64::MAX)
        );
        assert_eq!(memory_byte_ms(0, u64::MAX), 0);
    }
}
