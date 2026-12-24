"""The bytes a provider Agent signs for a metering statement (ADR-029 §6), so
that a tenant can check a statement itself. The six counters are totals since
the lease began, not figures for the period alone (Amendment 1). The genesis
hash binds a statement to its chain (Amendment 3)."""

from dataclasses import dataclass

_DOMAIN = b"openinfra-metering-v3\0"


@dataclass(frozen=True)
class MeteringStatement:
    genesis_hash: bytes  # genesis block hash of the lease's chain
    workload_id: str
    lease_id: str
    sequence: int
    period_start: int
    period_end: int
    metering_schema_version: int
    cpu_core_seconds: int
    ram_mb_seconds: int
    storage_gb_seconds: int
    network_egress_mb: int
    network_ingress_mb: int
    gpu_seconds: int
    final_statement: bool


def metering_signed_bytes(statement: MeteringStatement) -> bytes:
    """The exact bytes of the signature. A value out of range raises OverflowError."""

    if len(statement.genesis_hash) != 32:
        raise ValueError("a genesis hash is 32 bytes")

    def prefixed(text: str) -> bytes:
        data = text.encode()
        return len(data).to_bytes(4, "big") + data

    def u64(value: int) -> bytes:
        return value.to_bytes(8, "big")

    return b"".join(
        (
            _DOMAIN,
            statement.genesis_hash,
            prefixed(statement.workload_id),
            prefixed(statement.lease_id),
            u64(statement.sequence),
            u64(statement.period_start),
            u64(statement.period_end),
            statement.metering_schema_version.to_bytes(4, "big"),
            u64(statement.cpu_core_seconds),
            u64(statement.ram_mb_seconds),
            u64(statement.storage_gb_seconds),
            u64(statement.network_egress_mb),
            u64(statement.network_ingress_mb),
            u64(statement.gpu_seconds),
            b"\x01" if statement.final_statement else b"\x00",
        )
    )
