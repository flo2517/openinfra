"""Refuses a spec whose limits the Agent cannot enforce, naming the field.

The table in sdk/vectors/spec-acceptance.json holds the accepted and refused
cases, read by the Go, TypeScript and Python tests. This check does not change
the bytes of any spec: encode_spec_payload still gives the exact bytes.
"""

from __future__ import annotations

from .bounds import checked_int

# 0 (unspecified, Docker), 1 (container) and 2 (VM) are accepted; above 2 is refused.
MAX_RUNTIME = 2


def check_spec_limits(
    cpu_cores: float, memory_mb: int, egress_mbps: int, runtime: int, *, is_function: bool = False
) -> None:
    # The upper bounds on CPU and memory depend on each Agent's settings, so the
    # client cannot check them; it checks only the lowest order an Agent takes.
    if not is_function:
        if not cpu_cores >= 0.01:
            raise ValueError(f"cpu_cores must be at least 0.01, got {cpu_cores}")
        checked_int("memory_mb", memory_mb, 1, (1 << 63) - 1)
    checked_int("egress_mbps", egress_mbps, 0, (1 << 31) - 1)
    checked_int("runtime", runtime, 0, MAX_RUNTIME)
