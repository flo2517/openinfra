package eventlog

import (
	"context"
	"errors"
	"testing"
)

// A repository without a pool must not be touched when an anchored entry
// arrives with no checker configured: it fails before any storage call.
func TestSubmitProviderSignedFailsClosedWithoutAnchorChecker(t *testing.T) {
	repository := NewPostgresRepository(nil)
	entry := Entry{
		SubjectType: SubjectWorkloadLifecycle,
		SubjectID:   []byte("11111111-1111-1111-1111-111111111111"),
		Sequence:    2,
		ChainAnchor: &ChainAnchor{LeaseID: 7},
	}
	err := repository.SubmitProviderSigned(context.Background(), "provider-a", entry, [32]byte{})
	if !errors.Is(err, ErrAnchorCheckUnavailable) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrAnchorCheckUnavailable", err)
	}
}

type errAnchorChecker struct{ err error }

func (c errAnchorChecker) LeaseExistsAtBlock(uint64, [32]byte) (bool, error) { return false, c.err }

func TestSubmitProviderSignedFailsClosedWhenAnchorCheckErrors(t *testing.T) {
	repository := NewPostgresRepository(nil)
	repository.SetChainAnchorChecker(errAnchorChecker{err: errors.New("node unreachable")})
	entry := Entry{
		SubjectType: SubjectWorkloadLifecycle,
		SubjectID:   []byte("11111111-1111-1111-1111-111111111111"),
		Sequence:    2,
		ChainAnchor: &ChainAnchor{LeaseID: 7},
	}
	err := repository.SubmitProviderSigned(context.Background(), "provider-a", entry, [32]byte{})
	if !errors.Is(err, ErrAnchorCheckUnavailable) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrAnchorCheckUnavailable", err)
	}
}
