# Test vectors for ADR-069 Amendment 5, the opening message (throwaway generator, not in the repo).
# Bytes are built here from the layout in the amendment; signatures come from OpenSSL.
import hashlib, json, os, struct, subprocess, sys

OUT = sys.argv[1]
WORK = os.environ.get("VECTOR_WORK_DIR", "/tmp")

def pkcs8_from_seed(seed: bytes, path: str):
    der = bytes.fromhex("302e020100300506032b657004220420") + seed
    with open(path + ".der", "wb") as f:
        f.write(der)
    subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", path + ".der", "-out", path], check=True, capture_output=True)

def public_of(path: str) -> bytes:
    der = subprocess.run(["openssl", "pkey", "-in", path, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    return der[-32:]

def sign(path: str, msg: bytes) -> bytes:
    msg_path = os.path.join(WORK, "msg.bin")
    with open(msg_path, "wb") as f:
        f.write(msg)
    sig_path = os.path.join(WORK, "sig.bin")
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", path, "-in", msg_path, "-out", sig_path],
                   check=True, capture_output=True)
    with open(sig_path, "rb") as f:
        return f.read()

def verify(pub_path_key: str, msg: bytes, sig: bytes) -> bool:
    msg_path = os.path.join(WORK, "vmsg.bin"); sig_path = os.path.join(WORK, "vsig.bin")
    open(msg_path, "wb").write(msg); open(sig_path, "wb").write(sig)
    r = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub_path_key, "-in", msg_path, "-sigfile", sig_path],
                       capture_output=True)
    return r.returncode == 0

DOMAIN = b"openinfra/ingress-preamble/v1\x00"
assert len(DOMAIN) == 30

def message(genesis, gateway, provider, lease, host_port, c_port, digest, nonce):
    hp = host_port.encode("ascii")
    assert len(hp) <= 64
    return (DOMAIN + genesis + gateway + provider + struct.pack("<Q", lease)
            + struct.pack("<H", len(hp)) + hp + struct.pack("<H", c_port) + digest + nonce)

def opening(lease, gateway, digest):
    return b"\x02" + struct.pack("<Q", lease) + gateway + digest

# Fixed test seeds (test keys only).
seeds = {
    "transport": bytes(range(1, 33)),
    "provider": bytes(range(33, 65)),
}
keys = {}
for name, seed in seeds.items():
    p = os.path.join(WORK, name + ".pem")
    pkcs8_from_seed(seed, p)
    keys[name] = (p, public_of(p))
# The gateway's account is its own key, separate from its transport key.
gw_seed = bytes(range(65, 97))
gw_path = os.path.join(WORK, "gateway.pem")
pkcs8_from_seed(gw_seed, gw_path)
gateway_account = public_of(gw_path)
transport_path, transport_pub = keys["transport"]
provider_account = keys["provider"][1]

genesis = bytes([0x11]) * 32
lease = 7
host_port = "192.0.2.10:40001"
c_port = 8080
digest = hashlib.sha256(b"test declaration revision 1").digest()
nonce = bytes([0x22]) * 32

op = opening(lease, gateway_account, digest)
msg = message(genesis, gateway_account, provider_account, lease, host_port, c_port, digest, nonce)
sig = sign(transport_path, msg)

# Public key file for the verification check
pub_pem = os.path.join(WORK, "transport_pub.pem")
subprocess.run(["openssl", "pkey", "-in", transport_path, "-pubout", "-out", pub_pem], check=True, capture_output=True)
assert verify(pub_pem, msg, sig), "the signature does not verify"

neg = []
# A different nonce (replay on another connection): the signature over the old message must fail.
other_nonce = bytes([0x23]) * 32
msg_other = message(genesis, gateway_account, provider_account, lease, host_port, c_port, digest, other_nonce)
neg.append({"name": "replayed signature on a connection with another nonce", "message_hex": msg_other.hex(),
            "signature_hex": sig.hex(), "accept": False})
# Another lease with the same signature.
msg_lease = message(genesis, gateway_account, provider_account, 8, host_port, c_port, digest, nonce)
neg.append({"name": "signature for lease 7 used for lease 8", "message_hex": msg_lease.hex(),
            "signature_hex": sig.hex(), "accept": False})
# Another port C (must be the declared port).
msg_c = message(genesis, gateway_account, provider_account, lease, host_port, 9090, digest, nonce)
neg.append({"name": "signature for C 8080 used for C 9090", "message_hex": msg_c.hex(),
            "signature_hex": sig.hex(), "accept": False})
# Another genesis.
msg_g = message(bytes([0x12]) * 32, gateway_account, provider_account, lease, host_port, c_port, digest, nonce)
neg.append({"name": "signature for another genesis", "message_hex": msg_g.hex(),
            "signature_hex": sig.hex(), "accept": False})
# A different host_port.
msg_h = message(genesis, gateway_account, provider_account, lease, "192.0.2.10:40002", c_port, digest, nonce)
neg.append({"name": "signature for another host_port", "message_hex": msg_h.hex(),
            "signature_hex": sig.hex(), "accept": False})
# Refusal cases: another account, another digest, another transport key, malformed host_port,
# a length that does not match, a wrong first byte, and openings of the wrong length.
other_provider = bytes(range(200, 232))  # a different provider account
other_seed = bytes(range(97, 129))
other_path = os.path.join(WORK, "other.pem"); pkcs8_from_seed(other_seed, other_path)
other_transport_pub = public_of(other_path)
other_gateway = other_transport_pub  # a different account from the real gateway
other_digest = hashlib.sha256(b"test declaration revision 2").digest()
def raw_message(hp_bytes, hp_len_field=None, provider=provider_account, gw=gateway_account, dig=digest, cport=c_port):
    ln = len(hp_bytes) if hp_len_field is None else hp_len_field
    return (DOMAIN + genesis + gw + provider + struct.pack("<Q", lease)
            + struct.pack("<H", ln) + hp_bytes + struct.pack("<H", cport) + dig + nonce)
extra_neg = [
    ("another gateway account", message(genesis, other_gateway, provider_account, lease, host_port, c_port, digest, nonce), sig),
    ("another provider account", raw_message(host_port.encode(), provider=other_provider), sig),
    ("another declaration digest", message(genesis, gateway_account, provider_account, lease, host_port, c_port, other_digest, nonce), sig),
    ("signature from another transport key", msg, sign(other_path, msg)),
    ("host_port of zero bytes", raw_message(b""), sign(transport_path, raw_message(b""))),
    ("host_port of 65 bytes", raw_message(b"a" * 65), sign(transport_path, raw_message(b"a" * 65))),
    ("host_port length field larger than the bytes", raw_message(host_port.encode(), hp_len_field=len(host_port) + 1), sig),
]
FORMAT_ONLY = {"host_port of zero bytes", "host_port of 65 bytes", "host_port length field larger than the bytes"}
for name, m, sg in extra_neg:
    refused_by = "format" if name in FORMAT_ONLY else "signature"
    neg.append({"name": name, "message_hex": m.hex(), "signature_hex": sg.hex(), "accept": False, "refused_by": refused_by})
    if refused_by == "signature":
        assert not verify(pub_pem, m, sg), name
op_bad = [
    ("opening of 72 bytes", op[:72]),
    ("opening of 74 bytes", op + b"\x00"),
    ("opening with first byte 0x01", b"\x01" + op[1:]),
]
for n in neg:
    if n.get("refused_by", "signature") == "signature":
        assert not verify(pub_pem, bytes.fromhex(n["message_hex"]), bytes.fromhex(n["signature_hex"])), n["name"]

doc = {
    "amendment": "ADR-069 Amendment 5 (Proposed)",
    "note": "Test keys only. Layout: see the amendment, section 3. Signature: Ed25519 (RFC 8032) by the transport key.",
    "domain_hex": DOMAIN.hex(),
    "inputs": {
        "genesis_hex": genesis.hex(),
        "gateway_account_hex": gateway_account.hex(),
        "provider_account_hex": provider_account.hex(),
        "transport_public_hex": transport_pub.hex(),
        "lease": lease,
        "host_port": host_port,
        "container_port": c_port,
        "declaration_digest_hex": digest.hex(),
        "nonce_hex": nonce.hex(),
    },
    "opening_hex": op.hex(),
    "opening_length": len(op),
    "message_hex": msg.hex(),
    "message_length": len(msg),
    "signature_hex": sig.hex(),
    "accept": True,
    "refusals": neg,
    "malformed_openings": [{"name": n, "opening_hex": h.hex(), "accept": False} for n, h in op_bad],
}
with open(OUT, "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
print("opening", len(op), "message", len(msg), "signature", len(sig), "negatives", len(neg))
