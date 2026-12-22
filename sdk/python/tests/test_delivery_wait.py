"""The wait for the finalized scheduling decision, the consumer check, and the sealing target.

The ScheduledWorkloads keys are checked against Go's blockchainbridge.MapStorageKey on
sdk/vectors/scheduling-storage-go.json. The wait runs on a fake clock and sleep, so it is deterministic.
"""

import hashlib
import json
import pathlib

import pytest

from tenant_sdk.delivery import (
    DeliveryError,
    encryption_keys_storage_key,
    scheduled_workloads_storage_key,
    sealing_target,
    wait_for_scheduled_workload,
)
from tenant_sdk.storage import lease_storage_key

GOLDEN = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "scheduling-storage-go.json").read_text())
HEAD = "0x" + "bb" * 32
CONSUMER = hashlib.sha256(b"wait-consumer").digest()
OTHER = hashlib.sha256(b"someone-else").digest()
SPEC = hashlib.sha256(b"wait-spec").digest()
PROVIDER = hashlib.sha256(b"wait-provider").digest()
PROVIDER_KEY = bytes([7]) * 1216


@pytest.mark.parametrize("row", GOLDEN, ids=[r["spec_hash"][:10] for r in GOLDEN])
def test_the_scheduled_workloads_key_equals_gos(row):
    assert "0x" + scheduled_workloads_storage_key(bytes.fromhex(row["spec_hash"])).hex() == row["storage_key"]


class FakeChain:
    """Answers finalized-head reads from a script: a list of values for ScheduledWorkloads, then fixed records."""

    def __init__(self, scheduled_answers, leases=None, keys=None):
        self.scheduled_answers = list(scheduled_answers)
        self.leases = leases or {}
        self.keys = keys or {}
        self.calls = []

    def __call__(self, method, params):
        self.calls.append((method, params))
        if method == "chain_getFinalizedHead":
            return HEAD
        if method != "state_getStorage":
            raise AssertionError(method)
        key_hex, head = params
        assert head == HEAD
        key = bytes.fromhex(key_hex[2:])
        if key == scheduled_workloads_storage_key(SPEC):
            return self.scheduled_answers.pop(0) if len(self.scheduled_answers) > 1 else self.scheduled_answers[0]
        for lease_id, value in self.leases.items():
            if key == lease_storage_key(lease_id):
                return "0x" + value.hex()
        for provider, value in self.keys.items():
            if key == encryption_keys_storage_key(provider):
                return "0x" + value.hex()
        return None


def _scheduled(lease_id: int, consumer: bytes) -> str:
    return "0x" + lease_id.to_bytes(8, "little").hex() + consumer.hex()


def _lease_record(provider: bytes) -> bytes:
    # The lease names this consumer and this spec hash, so the sealing checks pass for the honest path.
    value = bytearray(105)
    value[0:32] = provider
    value[32:64] = CONSUMER
    value[64:96] = SPEC
    return bytes(value)


class FakeTime:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def test_the_wait_returns_the_lease_once_the_decision_finalizes():
    chain = FakeChain([None, None, _scheduled(77, CONSUMER)])
    time = FakeTime()
    assert wait_for_scheduled_workload(chain, SPEC, CONSUMER, timeout=30, poll=1, sleep=time.sleep, clock=time.clock) == 77
    assert time.sleeps == [1, 1]


def test_a_decision_naming_another_consumer_is_refused():
    chain = FakeChain([_scheduled(77, OTHER)])
    with pytest.raises(DeliveryError, match="another consumer"):
        wait_for_scheduled_workload(chain, SPEC, CONSUMER, sleep=FakeTime().sleep, clock=FakeTime().clock)


def test_a_wait_that_never_finalizes_times_out_loudly():
    chain = FakeChain([None])
    time = FakeTime()
    with pytest.raises(DeliveryError, match="did not finalize"):
        wait_for_scheduled_workload(chain, SPEC, CONSUMER, timeout=5, poll=1, sleep=time.sleep, clock=time.clock)


def test_a_scheduled_value_of_the_wrong_length_is_refused():
    chain = FakeChain(["0x" + "00" * 39])
    with pytest.raises(DeliveryError, match="expected 40"):
        wait_for_scheduled_workload(chain, SPEC, CONSUMER, sleep=FakeTime().sleep, clock=FakeTime().clock)


def test_the_sealing_target_is_the_provider_the_finalized_lease_names():
    chain = FakeChain(
        [_scheduled(77, CONSUMER)],
        leases={77: _lease_record(PROVIDER)},
        keys={PROVIDER: PROVIDER_KEY},
    )
    lease_id, provider, key = sealing_target(chain, SPEC, CONSUMER, sleep=FakeTime().sleep, clock=FakeTime().clock)
    assert (lease_id, provider, key) == (77, PROVIDER, PROVIDER_KEY)


def test_a_consumer_mismatch_stops_before_any_lease_is_read():
    chain = FakeChain([_scheduled(77, OTHER)], leases={77: _lease_record(PROVIDER)}, keys={PROVIDER: PROVIDER_KEY})
    with pytest.raises(DeliveryError):
        sealing_target(chain, SPEC, CONSUMER, sleep=FakeTime().sleep, clock=FakeTime().clock)
    lease_key = "0x" + lease_storage_key(77).hex()
    assert not any(method == "state_getStorage" and params[0] == lease_key for method, params in chain.calls)
