package gateway

// The signed lease endpoint record (ADR-069 Amendment 3). A provider's Agent signs,
// for one lease, the address the gateway may dial and the Agent's key fingerprint.
// The record is served by the mailboxes; the chain decides who may be routed, and
// this record only says where to dial. The reader here checks the bytes, the
// signature and the lease's window. Nothing here reads the chain or a network.
//
// Signed bytes, in order (little endian for every integer, no other field):
//
//	domain        "openinfra/ingress-endpoint/v1" + NUL
//	version       u8 = 1
//	genesis       32
//	lease_id      u64
//	provider      32
//	port          u16 (P, the host port the Agent published for the lease)
//	container_port u16 (C, version 2 only: the container port the tenant declared)
//	key_fingerprint 32
//	signed_at     u64 unix seconds
//	lifetime      u32 seconds, at most MaxLeaseRecordLifetime
//	host_port_len u32, at most MaxLeaseHostPort
//	host_port     ASCII "literal-IP:port"
//
// Version 2 (ADR-069 Amendment 5 §4) adds container_port after port, and its version byte is 2.
// A record with no container port is version 1; a version 1 record routes to nothing, because
// the gateway routes only to a container whose port the tenant declared.
//
// The wire form is the signed bytes followed by a 64-byte Ed25519 signature over them.

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const (
	leaseRecordDomain        = "openinfra/ingress-endpoint/v1\x00"
	leaseRecordVersion       = 1
	leaseRecordVersion2      = 2
	MaxLeaseRecordLifetime   = 3600
	MaxLeaseHostPort         = 64
	leaseRecordFutureSkew    = 60 // seconds a signed_at may lead the reader's clock
	leaseRecordSignedMaxSize = 219
	leaseRecordWireMaxSize   = leaseRecordSignedMaxSize + ed25519.SignatureSize
)

// ErrLeaseRecord is the one error a refused record returns. The reason is for logs
// only; the caller never shows it to the tenant.
var ErrLeaseRecord = errors.New("lease endpoint record refused")

// LeaseRecord is the decoded content of one record.
type LeaseRecord struct {
	Genesis        [32]byte
	LeaseID        uint64
	Provider       [32]byte
	Port           uint16
	ContainerPort  uint16 // version 2 only; 0 means version 1 (no container port)
	KeyFingerprint [32]byte
	SignedAt       uint64
	Lifetime       uint32
	HostPort       string
}

// SignedBytes returns the bytes that are signed.
func (r LeaseRecord) SignedBytes() []byte {
	b := make([]byte, 0, leaseRecordSignedMaxSize)
	b = append(b, leaseRecordDomain...)
	if r.ContainerPort != 0 {
		b = append(b, leaseRecordVersion2)
	} else {
		b = append(b, leaseRecordVersion)
	}
	b = append(b, r.Genesis[:]...)
	b = binary.LittleEndian.AppendUint64(b, r.LeaseID)
	b = append(b, r.Provider[:]...)
	b = binary.LittleEndian.AppendUint16(b, r.Port)
	if r.ContainerPort != 0 {
		b = binary.LittleEndian.AppendUint16(b, r.ContainerPort)
	}
	b = append(b, r.KeyFingerprint[:]...)
	b = binary.LittleEndian.AppendUint64(b, r.SignedAt)
	b = binary.LittleEndian.AppendUint32(b, r.Lifetime)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(r.HostPort)))
	b = append(b, r.HostPort...)
	return b
}

// SignLeaseRecord returns the wire form of r: the signed bytes and the signature.
func SignLeaseRecord(priv ed25519.PrivateKey, r LeaseRecord) ([]byte, error) {
	if err := r.checkShape(); err != nil {
		return nil, err
	}
	signed := r.SignedBytes()
	return append(signed, ed25519.Sign(priv, signed)...), nil
}

// checkShape refuses a record the reader would refuse: a host_port that is not a
// literal address and port, a port that differs from the record's port, or a
// lifetime out of range.
func (r LeaseRecord) checkShape() error {
	if len(r.HostPort) == 0 || len(r.HostPort) > MaxLeaseHostPort {
		return ErrLeaseRecord
	}
	for i := 0; i < len(r.HostPort); i++ {
		c := r.HostPort[i]
		if c <= ' ' || c >= 0x7f {
			return ErrLeaseRecord
		}
	}
	host, port, err := net.SplitHostPort(r.HostPort)
	if err != nil {
		return ErrLeaseRecord
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return ErrLeaseRecord // a name is refused: the gateway dials literal addresses only
	}
	if port != strconv.Itoa(int(r.Port)) || r.Port == 0 {
		return ErrLeaseRecord
	}
	// LR2: one spelling. No zone, no IPv4-mapped IPv6, and the text must be the one the
	// parsed address prints (lower case, canonical zeros, brackets for IPv6).
	addr, _ := netip.ParseAddr(host)
	if addr.Zone() != "" || addr.Is4In6() {
		return ErrLeaseRecord
	}
	if netip.AddrPortFrom(addr, r.Port).String() != r.HostPort {
		return ErrLeaseRecord
	}
	if r.Lifetime == 0 || r.Lifetime > MaxLeaseRecordLifetime {
		return ErrLeaseRecord
	}
	return nil
}

// VerifyLeaseRecord checks wire against the lease asked for (LR1), the expected genesis
// and provider, and the provider's present signing key, at reader time now. It returns
// the record only when every check passes. Where the address may be dialled is decided
// separately, by CheckLeaseAddress (LR3).
func VerifyLeaseRecord(wire []byte, genesis, provider [32]byte, lease uint64, presentKey ed25519.PublicKey, now time.Time) (LeaseRecord, error) {
	if len(wire) < ed25519.SignatureSize || len(wire) > leaseRecordWireMaxSize {
		return LeaseRecord{}, ErrLeaseRecord
	}
	signed, sig := wire[:len(wire)-ed25519.SignatureSize], wire[len(wire)-ed25519.SignatureSize:]
	if len(presentKey) != ed25519.PublicKeySize || !ed25519.Verify(presentKey, signed, sig) {
		return LeaseRecord{}, ErrLeaseRecord
	}
	r, rest, err := parseSigned(signed)
	if err != nil || len(rest) != 0 {
		return LeaseRecord{}, ErrLeaseRecord
	}
	if r.Genesis != genesis || r.Provider != provider || r.LeaseID != lease {
		return LeaseRecord{}, ErrLeaseRecord
	}
	if err := r.checkShape(); err != nil {
		return LeaseRecord{}, err
	}
	t := uint64(now.Unix())
	if r.SignedAt > t+leaseRecordFutureSkew {
		return LeaseRecord{}, ErrLeaseRecord // dated ahead: it would hold the highest slot for years
	}
	if t >= r.SignedAt+uint64(r.Lifetime) {
		return LeaseRecord{}, ErrLeaseRecord // expired
	}
	return r, nil
}

// parseSigned reads the signed bytes, checking each length before it slices.
func parseSigned(b []byte) (LeaseRecord, []byte, error) {
	var r LeaseRecord
	if len(b) < len(leaseRecordDomain) || string(b[:len(leaseRecordDomain)]) != leaseRecordDomain {
		return r, nil, ErrLeaseRecord
	}
	b = b[len(leaseRecordDomain):]
	take := func(n int) ([]byte, bool) {
		if len(b) < n {
			return nil, false
		}
		out := b[:n]
		b = b[n:]
		return out, true
	}
	v, ok := take(1)
	if !ok || (v[0] != leaseRecordVersion && v[0] != leaseRecordVersion2) {
		return r, nil, ErrLeaseRecord
	}
	version := v[0]
	f, ok := take(32)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	copy(r.Genesis[:], f)
	f, ok = take(8)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	r.LeaseID = binary.LittleEndian.Uint64(f)
	f, ok = take(32)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	copy(r.Provider[:], f)
	f, ok = take(2)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	r.Port = binary.LittleEndian.Uint16(f)
	if version == leaseRecordVersion2 {
		f, ok = take(2)
		if !ok {
			return r, nil, ErrLeaseRecord
		}
		r.ContainerPort = binary.LittleEndian.Uint16(f)
		if r.ContainerPort == 0 {
			return r, nil, ErrLeaseRecord // version 2 always names a container port
		}
	}
	f, ok = take(32)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	copy(r.KeyFingerprint[:], f)
	f, ok = take(8)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	r.SignedAt = binary.LittleEndian.Uint64(f)
	f, ok = take(4)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	r.Lifetime = binary.LittleEndian.Uint32(f)
	f, ok = take(4)
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	n := binary.LittleEndian.Uint32(f)
	if n == 0 || n > MaxLeaseHostPort {
		return r, nil, ErrLeaseRecord
	}
	hp, ok := take(int(n))
	if !ok {
		return r, nil, ErrLeaseRecord
	}
	r.HostPort = string(hp)
	return r, b, nil
}

// CheckLeaseAddress applies the address rule of ADR-013 Amendment 1 to a verified
// record: loopback, unspecified, multicast, link-local, private, shared (CGNAT) and
// the other refused ranges are refused unless allowLoopback is set for development.
// It is applied when the record is taken and again at dial (the dial check is in
// dialControl). The record's byte layout does not depend on it.
func CheckLeaseAddress(r LeaseRecord, allowLoopback bool) error {
	host, _, err := net.SplitHostPort(r.HostPort)
	if err != nil {
		return ErrLeaseRecord
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ErrLeaseRecord
	}
	if err := checkTarget(net.IP(addr.AsSlice()), allowLoopback); err != nil {
		return ErrLeaseRecord
	}
	return nil
}
