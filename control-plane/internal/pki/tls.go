package pki

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// CurvePreferences returns the key-agreement curve list every tls.Config
// in this repository sets, per ADR-048 §2: the hybrid post-quantum
// X25519MLKEM768 first, then X25519, and nothing else. ADR-048 §1
// prohibits NIST P-256 (secp256r1/prime256v1), P-384 and P-521 in every
// key agreement an OpenInfra component generates, accepts or verifies,
// so Go's default curve list -- which includes those three -- must never
// apply to a tls.Config built here. Both allowed curves are ECDHE-class
// key agreement (X25519MLKEM768 is a hybrid MLKEM-768 + X25519 KEM),
// which is all TLS 1.3 key exchange uses; every listener and client in
// this repository already requires TLS 1.3, so no cipher-suite change
// accompanies this (TLS 1.3's suite list is AEAD-only and carries no
// key-agreement choice of its own).
func CurvePreferences() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
}

// RequireEd25519Leaf is a tls.Config VerifyConnection callback implementing
// ADR-048 §1/§2's leaf-key rule in both directions of an OpenInfra mTLS
// connection: whoever sets it refuses a peer whose leaf certificate -- or
// any intermediate certificate the peer presents alongside it -- has a key
// that is not Ed25519.
//
// Whole-chain scope (issue #260 item 1, review #258 follow-up): the check
// walks EVERY certificate in conn.PeerCertificates, not just the leaf. A
// leaf-only check lets a P-256 INTERMEDIATE CA signing an Ed25519 leaf
// through -- the intermediate's own key is P-256, so checking each link's
// key type rejects exactly that chain (unexploitable today: IssueLeaf
// forces Ed25519 leaves and the dev CA has no intermediate issuance path,
// but ADR-048 §1 prohibits NIST curves in every certificate an OpenInfra
// component "accepts or verifies", and verifying the whole chain costs
// nothing). The check tests each certificate's public key type rather than
// its signature algorithm on purpose: an RSA external CA that LoadCA
// documents as acceptable signs Ed25519 leaves with SHA256-RSA signatures,
// so a signature-algorithm check would reject that tolerated deployment
// for nothing. Nor does the key-type check let a NIST signature hide
// behind an Ed25519 key: x509 verification dispatches on the certificate's
// declared signature algorithm, so a link whose issuer key is Ed25519 can
// only ever carry a valid Ed25519 signature -- an ECDSA/RSA-declared
// signature over Ed25519 key material fails CheckSignature/
// CheckSignatureFrom outright. With every presented certificate's key
// Ed25519, no NIST-curve signature can survive verification anywhere in
// the chain; the only non-Ed25519 signature that can remain is the
// tolerated external RSA root's, which is never presented as a peer
// certificate and carries no NIST curve.
//
// Client side (the original issue #242 wiring): an OpenInfra client refuses
// any server whose leaf certificate key is not Ed25519. ADR-027 already
// constrains what the CA issues (IssueLeaf returns ErrNotEd25519Key
// otherwise), and the Agent's rustls verifier only accepts Ed25519
// handshake signatures, but Go's crypto/tls would otherwise accept an RSA
// or ECDSA server leaf that chains to a trusted CA -- including an ECDSA
// P-256 leaf, whose very existence ADR-048 prohibits. Setting this on a
// client config makes that client reject such a server even when the chain
// itself verifies.
//
// Server side (the owner-review blocker, closed the same way): both Control
// Plane server configs -- pki.ServerTLSConfig and the fallback config in
// cmd/controlplane/main.go -- set this on VerifyConnection, so the server
// refuses a joining client's non-Ed25519 leaf too. ServerTLSConfig's
// bootstrap trust branch (ClientCertVerifier's IsSelfSigned path) accepts
// the *shape* of any well-formed self-signed certificate per ADR-027 §2,
// and the fallback's RequireAndVerifyClientCert verifies the chain but not
// the key type; without this callback a self-signed (or CA-chained) P-256
// client certificate would complete the handshake and Go would verify its
// P-256 CertificateVerify -- exactly the "accepts or verifies" a NIST key
// ADR-048 §1 prohibits.
//
// Only OpenInfra mTLS peers (the Control Plane, Provider Agents) present
// these certificates. Browser-facing RSA certificates are the one RSA
// exception ADR-048 §1 allows ("Browser-facing HTTPS certificates only"),
// and no Go client in this repository talks to one -- the dashboard and
// OpenStack API HTTP surfaces are served by this process without TLS and
// terminate at a deployment-layer reverse proxy at most. The server-side
// rule is stricter still: a Control Plane listener presents its own leaf
// (whatever the operator's deployment gave it) but admits only Ed25519
// client leaves, and TestEveryClientAuthTLSConfigEnforcesEd25519Leaf keeps
// every future server literal wired this way.
func RequireEd25519Leaf(conn tls.ConnectionState) error {
	if len(conn.PeerCertificates) == 0 {
		return errors.New("pki: peer presented no certificate (ADR-048 requires an Ed25519 mTLS leaf)")
	}
	for i, cert := range conn.PeerCertificates {
		if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {
			role := "leaf"
			if i > 0 {
				role = fmt.Sprintf("intermediate at chain position %d", i)
			}
			return fmt.Errorf("pki: peer certificate %s has key %T, not Ed25519 (ADR-048 §1/§2: the leaf and every intermediate it presents must be Ed25519)", role, cert.PublicKey)
		}
	}
	return nil
}

// ClientCertVerifier returns a crypto/tls VerifyPeerCertificate callback
// implementing ADR-027 §2's dual trust basis for the Control Plane's mTLS
// listener -- the Go-side mirror of provider-agent's
// AllowlistClientCertVerifier (ADR-013 §3), same shape, opposite
// direction:
//
//  1. If the presented certificate chains to this CA, the connection is a
//     previously enrolled/renewed provider. Its bound identity is checked
//     against revocation (ADR-027 §4 "new handshakes") before the
//     handshake is allowed to complete -- a revoked provider's
//     cryptographically valid, CA-chained certificate is rejected
//     outright, not just excluded from scheduling.
//  2. Otherwise, if the certificate is at least a well-formed self-signed
//     certificate, the handshake is allowed to proceed -- this is the
//     ADR-027 §2 bootstrap trust class for BeginJoin/CompleteJoin. The TLS
//     layer grants no authorization by itself here: UnaryServerInterceptor
//     is what actually restricts a non-CA-chained connection to exactly
//     those two RPCs, and CompleteJoin's own Ed25519 challenge-signature
//     check is what actually authorizes anything.
//  3. Anything else (unparsable, or neither chained nor self-signed) is
//     rejected.
//
// The server must set ClientAuth: tls.RequireAnyClientCert (not
// RequireAndVerifyClientCert) so Go's own default chain verification --
// which would reject a self-signed certificate before this callback ever
// runs -- is not performed; this callback is the sole verifier.
//
// ADR-048 §1/§2 note: this callback decides the *trust basis* only. The
// leaf *key type* is enforced one layer up, by the tls.Config that carries
// it: ServerTLSConfig (and the fallback config in cmd/controlplane/main.go)
// sets VerifyConnection: RequireEd25519Leaf, so neither the CA-chained nor
// the self-signed bootstrap branch can admit a P-256 (or RSA) client leaf
// -- a joining client must present an Ed25519 certificate on either trust
// basis. See TestEveryClientAuthTLSConfigEnforcesEd25519Leaf.
func (ca *CA) ClientCertVerifier(revocation RevocationChecker) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("pki: no client certificate presented")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("pki: parse client certificate: %w", err)
		}
		now := time.Now()
		if ca.ChainVerified(cert, now) {
			providerID, idOK := IdentityFromCertificate(cert)
			if !idOK {
				return fmt.Errorf("pki: CA-chained certificate has no bound provider identity")
			}
			if revocation != nil {
				// Fail closed: ADR-027 leaves the "revocation store
				// unavailable" case unresolved, and this is the trust
				// boundary between every Agent and the Control Plane, so a
				// Redis outage rejects new handshakes rather than risk
				// admitting a revoked provider. This does mean a Redis
				// outage temporarily blocks all new mTLS connections
				// system-wide -- a deliberate availability-for-security
				// trade-off, called out in the implementing PR, not an
				// oversight.
				revoked, revErr := revocation.IsRevoked(context.Background(), providerID)
				if revErr != nil {
					slog.Warn("pki: revocation check unavailable during handshake; rejecting", "provider_id", providerID, "error", revErr)
					return fmt.Errorf("pki: revocation status unavailable for provider %s", providerID)
				}
				if revoked {
					return fmt.Errorf("pki: provider %s is revoked", providerID)
				}
			}
			return nil
		}
		if IsSelfSigned(cert) {
			return nil
		}
		return fmt.Errorf("pki: client certificate is neither Control-Plane-issued nor a well-formed self-signed bootstrap certificate")
	}
}

// ServerTLSConfig builds the *tls.Config for the Control Plane's gRPC
// listener: serverCert is the Control Plane's own long-lived identity
// (unchanged by ADR-027, still generated the way
// deployments/scripts/generate-dev-certs.sh's server.crt/server.key are
// today); ca is the same CA used for leaf issuance, doubling here as the
// client verifier; revocation may be nil only in tests that don't exercise
// revocation.
//
// VerifyConnection: RequireEd25519Leaf enforces ADR-048 §1/§2 on the
// client side of this listener: ClientCertVerifier's bootstrap branch
// (IsSelfSigned) admits any well-formed self-signed certificate's trust
// basis, and its CA-chained branch trusts whatever chains to ca -- neither
// checks the leaf key type, and Go would then happily verify a P-256
// CertificateVerify. This callback is what makes a non-Ed25519 client leaf
// fail the handshake on both branches; the owner review of PR #258 required
// it on both Control Plane server configs (this one and the fallback in
// cmd/controlplane/main.go).
func ServerTLSConfig(serverCert tls.Certificate, ca *CA, revocation RevocationChecker) *tls.Config {
	return &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{serverCert},
		ClientAuth:            tls.RequireAnyClientCert,
		VerifyPeerCertificate: ca.ClientCertVerifier(revocation),
		VerifyConnection:      RequireEd25519Leaf,
		CurvePreferences:      CurvePreferences(),
	}
}
