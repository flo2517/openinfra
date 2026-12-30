package pki

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/openinfra/network/internal/keyinforce"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// RefusalKey is the trailer that names a refusal the Agent acts on by itself. RefusalJoinAgain is sent only when the
// certificate itself is refused. Any other failure of the Control Plane answers "try later" and carries no trailer.
const (
	RefusalKey       = "openinfra-refusal"
	RefusalJoinAgain = "join-again"
)

// JoinAgainRefusal refuses a certificate itself. It tells the Agent to join again, in a trailer the Agent reads.
func JoinAgainRefusal(ctx context.Context, message string) error {
	return JoinAgainRefusalWithCode(ctx, codes.Unauthenticated, message)
}

// JoinAgainRefusalWithCode is JoinAgainRefusal with the status code the call has always answered.
func JoinAgainRefusalWithCode(ctx context.Context, code codes.Code, message string) error {
	_ = grpc.SetTrailer(ctx, metadata.Pairs(RefusalKey, RefusalJoinAgain))
	return status.Error(code, message+": the Agent must join again")
}

// TryLaterFault answers a fault of the Control Plane. The certificate is not refused, so the Agent retries the same join
// later, with no trailer.
func TryLaterFault(message string) error {
	return status.Error(codes.Unavailable, message+": try later")
}

// CertificateRegistry records the leaf certificates the Control Plane issues to providers. Each serial is stored with the provider
// it was issued to and the key rotation counter the issuing join (or renewal) proved. A CA-chained certificate that names a
// provider is accepted only while its serial is on record for that provider and its counter equals the provider's stored counter.
type CertificateRegistry interface {
	// RecordCertificate stores a serial, the provider it was issued to, the counter it carries and when it expires.
	RecordCertificate(ctx context.Context, serial, providerID string, rotations uint64, expiresAt time.Time) error
	// CertificateRecord returns the provider and counter a serial was issued with, and whether the serial is on record.
	CertificateRecord(ctx context.Context, serial string) (providerID string, rotations uint64, found bool, err error)
	// ProviderRotations returns the provider's stored counter. It fails when the stored key state is not in force.
	ProviderRotations(ctx context.Context, providerID string) (uint64, error)
}

// IsProviderID reports whether value has the shape of a provider id: the lowercase hexadecimal SHA-256 of the identity key.
func IsProviderID(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

// checkRecordedCertificate refuses a CA-chained certificate that names a provider unless its serial is on record for that provider
// with the provider's stored counter. A certificate whose name is not a provider id is an operator-provisioned static identity: it
// has no serial to compare, so it is not checked here, and each handler decides on its signed request. Without a registry a
// provider's certificate cannot be checked, so it is refused.
func checkRecordedCertificate(ctx context.Context, certs CertificateRegistry, providerID, serial string) error {
	if !IsProviderID(providerID) {
		return nil
	}
	if certs == nil {
		return TryLaterFault("certificate records are not configured")
	}
	recordedFor, recordedRotations, recorded, err := certs.CertificateRecord(ctx, serial)
	if err != nil {
		return TryLaterFault("certificate record is unavailable")
	}
	if !recorded || recordedFor != providerID {
		return JoinAgainRefusal(ctx, "this certificate is not on record for its provider")
	}
	present, err := certs.ProviderRotations(ctx, providerID)
	if err != nil {
		// Only a key that is not settled refuses the certificate. A stale read or a database fault is the Control Plane's, and
		// the Agent waits and tries again.
		if errors.Is(err, keyinforce.ErrNotInForce) {
			return JoinAgainRefusal(ctx, "the provider's key state is not in force")
		}
		return TryLaterFault("the provider's key state cannot be read now")
	}
	if recordedRotations != present {
		return JoinAgainRefusal(ctx, "this certificate was issued before a key rotation")
	}
	return nil
}
