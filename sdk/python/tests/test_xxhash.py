"""xxHash64 and twox128 against the reference xxhash package (Python xxhash 4.1.0,
the official implementation). The input is the i%251 pattern."""

from tenant_sdk.xxhash import twox128, xxh64

REFERENCE = [
    (0, 0, 17241709254077376921),
    (0, 1, 15397730242686860875),
    (1, 0, 16804241149081757544),
    (1, 1, 8581916712539923537),
    (3, 0, 16557408460946040285),
    (3, 1, 11679678306495673425),
    (4, 0, 18432908232848821278),
    (4, 1, 10687164564956016809),
    (7, 0, 1498682999415010002),
    (7, 1, 12631562390643439543),
    (8, 0, 9820687458478070669),
    (8, 1, 11325282522742279715),
    (15, 0, 12198270006012390445),
    (15, 1, 14270404570989268558),
    (16, 0, 4951407828574235127),
    (16, 1, 15943359457439590593),
    (17, 0, 6198050452789369270),
    (17, 1, 7639744905567609271),
    (31, 0, 14071165763202158305),
    (31, 1, 17307618267754888700),
    (32, 0, 14696824831085589172),
    (32, 1, 15514451457588705940),
    (33, 0, 888155921178136237),
    (33, 1, 11777337846192471705),
    (63, 0, 16315039391072357967),
    (63, 1, 5937129724024259989),
    (64, 0, 17854084224570037232),
    (64, 1, 4388122281962448576),
    (65, 0, 14059875451936196187),
    (65, 1, 14527123214113322947),
    (100, 0, 7692681977284421015),
    (100, 1, 4402730027071467555),
    (1000, 0, 17511948404522702035),
    (1000, 1, 4456491351457390131),
]


def pattern(n: int) -> bytes:
    return bytes(i % 251 for i in range(n))


def test_xxh64_equals_the_reference_for_each_length_and_seed():
    for n, seed, digest in REFERENCE:
        assert xxh64(pattern(n), seed) == digest, f"len {n} seed {seed}"


def test_xxh64_of_the_empty_input_is_the_published_value():
    assert xxh64(b"") == 0xEF46DB3751D8E999


def test_twox128_matches_the_go_lease_prefix():
    # blockchainbridge's leaseStorageKey starts with these two halves.
    assert twox128(b"Lease").hex() == "96e99f6c003931fd28eed767a8a918c7"
    assert twox128(b"Leases").hex() == "dcacfdc7cf2aee764aab63f7cc97dc25"
