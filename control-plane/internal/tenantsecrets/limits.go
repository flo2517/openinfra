package tenantsecrets

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
)

// Limits accepted by ADR-051 (open question 2, decided 2026-12-18).
const (
	// MaxSecretsPerLease is the most secrets one lease may carry.
	MaxSecretsPerLease = 16
	// MaxSecretBytes is the largest single secret value (64 KiB).
	MaxSecretBytes = 64 * 1024
	// MaxEnvelopeBytes is ADR-045 §4's bound on a sealed envelope, which
	// mailbox.MaxEnvelopeBytes enforces (256 KiB). It is duplicated here as a
	// constant so a tenant-side check can refuse a set before sealing; a test
	// pins it to the mailbox's value.
	//
	// Note that 16 secrets of 64 KiB (1 MiB) cannot all fit in one 256 KiB
	// envelope: the per-secret and per-lease limits are maxima, and the
	// envelope bound is the third, binding limit (see ValidateSet).
	MaxEnvelopeBytes = 256 * 1024
	// MaxNameBytes bounds a secret name.
	MaxNameBytes = 64
)

// Errors returned by name and set validation.
var (
	ErrInvalidName    = errors.New("tenantsecrets: invalid secret name")
	ErrDuplicateName  = errors.New("tenantsecrets: duplicate secret name")
	ErrTooManySecrets = errors.New("tenantsecrets: too many secrets")
	ErrSecretTooLarge = errors.New("tenantsecrets: secret value too large")
	ErrSetTooLarge    = errors.New("tenantsecrets: secret set exceeds the envelope bound")
	ErrEmptySecret    = errors.New("tenantsecrets: empty secret value")
)

// SecretIDDomain prefixes the secret id hash. ADR-051 §4 defines
// secret_id = sha256(secret name); the domain keeps the id from colliding with
// any other sha256 of a short string, and the name is committed under it.
const secretIDDomain = "openinfra-secret-id-v1\x00"

// nameRE is the accepted shape of a secret name: it becomes a file name in the
// workload's secret mount (ADR-051 §4), so it must be a single, plain path
// component. Letters, digits, '.', '_' and '-' only; it must start with an
// alphanumeric character, which also rules out "." and "..", hidden files and
// separators.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ValidateName checks a secret name. It is the single gate the tenant client
// and (in a later slice) the Agent apply, so a name that is safe to join onto a
// mount path is the only kind that exists.
func ValidateName(name string) error {
	if name == "" || len(name) > MaxNameBytes || !nameRE.MatchString(name) {
		return fmt.Errorf("%w: %q (1-%d chars of [A-Za-z0-9._-], starting with a letter or digit)",
			ErrInvalidName, name, MaxNameBytes)
	}
	return nil
}

// SecretID returns the 32-byte secret id of a validated name:
// sha256("openinfra-secret-id-v1\0" || name).
func SecretID(name string) ([32]byte, error) {
	if err := ValidateName(name); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256([]byte(secretIDDomain + name)), nil
}

// Secret is one named secret value, as the tenant supplies it.
type Secret struct {
	Name  string
	Value []byte
}

// ValidateSet checks a lease's secret set against ADR-051's limits: at most
// MaxSecretsPerLease secrets, unique valid names, no empty value, each value at
// most MaxSecretBytes, and the sum of the values plus names within
// MaxEnvelopeBytes (a conservative proxy for the sealed envelope: the rest of
// the spec rides in the same envelope, so a set that already fills it cannot
// ship; the exact bound is applied again when the spec is sealed).
func ValidateSet(secrets []Secret) error {
	if len(secrets) > MaxSecretsPerLease {
		return fmt.Errorf("%w: %d (maximum %d)", ErrTooManySecrets, len(secrets), MaxSecretsPerLease)
	}
	seen := make(map[string]struct{}, len(secrets))
	total := 0
	for _, s := range secrets {
		if err := ValidateName(s.Name); err != nil {
			return err
		}
		if _, dup := seen[s.Name]; dup {
			return fmt.Errorf("%w: %q", ErrDuplicateName, s.Name)
		}
		seen[s.Name] = struct{}{}
		if len(s.Value) == 0 {
			return fmt.Errorf("%w: %q", ErrEmptySecret, s.Name)
		}
		if len(s.Value) > MaxSecretBytes {
			return fmt.Errorf("%w: %q is %d bytes (maximum %d)", ErrSecretTooLarge, s.Name, len(s.Value), MaxSecretBytes)
		}
		total += len(s.Value) + len(s.Name)
	}
	if total > MaxEnvelopeBytes {
		return fmt.Errorf("%w: %d bytes of secret material (the envelope bound is %d)", ErrSetTooLarge, total, MaxEnvelopeBytes)
	}
	return nil
}
