package pki

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CertificateRegistry records the leaf certificates the Control Plane issues to providers. Each serial is stored with the provider
// it was issued to and the key rotation counter the issuing join (or renewal) proved. A CA-chained certificate that names a
// provider is accepted only while its serial is on record for that provider and its counter equals the provider's stored counter.
type CertificateRegistry interface {
	// RecordCertificate stores a serial, the provider it was issued to and the counter it carries.
	RecordCertificate(ctx context.Context, serial, providerID string, rotations uint64) error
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
		return status.Error(codes.Unauthenticated, "certificate records are not configured: the certificate cannot be checked")
	}
	recordedFor, recordedRotations, recorded, err := certs.CertificateRecord(ctx, serial)
	if err != nil {
		return status.Error(codes.Unavailable, "certificate record is unavailable")
	}
	if !recorded || recordedFor != providerID {
		return status.Error(codes.Unauthenticated, "this certificate is not on record for its provider: the Agent must join again")
	}
	present, err := certs.ProviderRotations(ctx, providerID)
	if err != nil {
		return status.Error(codes.Unauthenticated, "the provider's key state is not in force: the Agent must join again")
	}
	if recordedRotations != present {
		return status.Error(codes.Unauthenticated, "this certificate was issued before a key rotation: the Agent must join again")
	}
	return nil
}
