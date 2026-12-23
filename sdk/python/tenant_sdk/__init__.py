"""OpenInfra tenant SDK for Python (ADR-062 Stage D).

It mirrors the Go tenant client's encoders and signing, and is checked against
the same vectors (sdk/vectors/tenant-vectors.json). The TypeScript SDK in
sdk/typescript follows the same rules.
"""

from .calls import (
    LEASE_PALLET_INDEX,
    LOCATOR_LEN,
    MAX_DELIVERY_LOCATORS,
    REQUEST_COMPLETION_CALL_INDEX,
    SCHEDULE_WORKLOAD_CALL_INDEX,
    SCHEDULING_PALLET_INDEX,
    SPEC_VERSION_V2,
    ScheduleParams,
    encode_request_completion,
    encode_schedule_workload,
)
from .envelope import DOMAIN_PREFIX, SCHEME_ED25519, envelope_digest, public_key_from_seed, sign_envelope
from .metering import MeteringStatement, metering_signed_bytes
from .salt import SALT_INFO_PREFIX, derive_spec_salt
from .scale import compact

__all__ = [
    "DOMAIN_PREFIX",
    "LEASE_PALLET_INDEX",
    "LOCATOR_LEN",
    "MAX_DELIVERY_LOCATORS",
    "MeteringStatement",
    "REQUEST_COMPLETION_CALL_INDEX",
    "SALT_INFO_PREFIX",
    "SCHEDULE_WORKLOAD_CALL_INDEX",
    "SCHEDULING_PALLET_INDEX",
    "SCHEME_ED25519",
    "SPEC_VERSION_V2",
    "ScheduleParams",
    "compact",
    "derive_spec_salt",
    "encode_request_completion",
    "encode_schedule_workload",
    "envelope_digest",
    "public_key_from_seed",
    "sign_envelope",
    "metering_signed_bytes",
]
