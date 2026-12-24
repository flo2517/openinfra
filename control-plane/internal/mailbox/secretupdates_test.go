package mailbox

import (
	"bytes"
	"errors"
	"testing"
)

func tsiStub() []byte { return make([]byte, 64+3309) }

func sec(b byte) [32]byte {
	var s [32]byte
	s[0] = b
	return s
}

func TestSecretUpdatePutAndGet(t *testing.T) {
	st := NewSecretUpdateStore()
	body := []byte("sealed-update")
	if err := st.Put(7, owner(7), sec(1), 1, 1000, tsiStub(), body); err != nil {
		t.Fatal(err)
	}
	pending, ok := st.Get(7, sec(1))
	v, got := pending.Version, pending.Envelope
	if !ok || v != 1 || !bytes.Equal(got, body) {
		t.Fatalf("Get = (%d, %q, %v)", v, got, ok)
	}
}

// A later PUT must be strictly newer; the stored copy is independent of the
// caller's slice.
func TestSecretUpdateRefusesStaleAndEqualVersions(t *testing.T) {
	st := NewSecretUpdateStore()
	body := []byte("v2")
	if err := st.Put(7, owner(7), sec(1), 2, 1000, tsiStub(), body); err != nil {
		t.Fatal(err)
	}
	body[0] = 'X'
	for _, v := range []uint64{1, 2} {
		if err := st.Put(7, owner(7), sec(1), v, 1000, tsiStub(), []byte("older")); !errors.Is(err, ErrUpdateStale) {
			t.Errorf("version %d: err = %v, want ErrUpdateStale", v, err)
		}
	}
	if err := st.Put(7, owner(7), sec(1), 3, 1000, tsiStub(), []byte("v3")); err != nil {
		t.Fatalf("newer version refused: %v", err)
	}
	pending, _ := st.Get(7, sec(1))
	if pending.Version != 3 || string(pending.Envelope) != "v3" {
		t.Fatalf("after v3: (%d, %q)", pending.Version, pending.Envelope)
	}
}

func TestSecretUpdateSizeBound(t *testing.T) {
	st := NewSecretUpdateStore()
	if err := st.Put(1, owner(1), sec(1), 1, 1000, tsiStub(), make([]byte, MaxSecretUpdateBytes+1)); !errors.Is(err, ErrUpdateTooLarge) {
		t.Fatalf("err = %v, want ErrUpdateTooLarge", err)
	}
	if err := st.Put(1, owner(1), sec(1), 1, 1000, tsiStub(), make([]byte, MaxSecretUpdateBytes)); err != nil {
		t.Fatalf("update at the bound refused: %v", err)
	}
}

// The per-lease count (ADR-051 Q2) limits distinct secrets, not updates: a new
// version of a held secret never counts against it.
func TestSecretUpdateCountLimitPerLease(t *testing.T) {
	st := NewSecretUpdateStore()
	for i := 0; i < MaxSecretsPerLease; i++ {
		if err := st.Put(9, owner(9), sec(byte(i)), 1, 1000, tsiStub(), []byte("x")); err != nil {
			t.Fatalf("secret %d refused: %v", i, err)
		}
	}
	if err := st.Put(9, owner(9), sec(200), 1, 1000, tsiStub(), []byte("x")); !errors.Is(err, ErrTooManySecrets) {
		t.Fatalf("17th secret: err = %v, want ErrTooManySecrets", err)
	}
	if err := st.Put(9, owner(9), sec(0), 2, 1000, tsiStub(), []byte("x")); err != nil {
		t.Fatalf("new version of a held secret refused: %v", err)
	}
	// Another lease has its own budget.
	if err := st.Put(10, owner(10), sec(200), 1, 1000, tsiStub(), []byte("x")); err != nil {
		t.Fatalf("other lease refused: %v", err)
	}
}

func TestSecretUpdateDeleteLeaseIsIdempotent(t *testing.T) {
	st := NewSecretUpdateStore()
	_ = st.Put(3, owner(3), sec(1), 1, 1000, tsiStub(), []byte("a"))
	_ = st.Put(3, owner(3), sec(2), 1, 1000, tsiStub(), []byte("b"))
	_ = st.Put(4, owner(4), sec(1), 1, 1000, tsiStub(), []byte("c"))
	st.DeleteLease(3)
	st.DeleteLease(3)
	if _, ok := st.Get(3, sec(1)); ok {
		t.Fatal("lease 3 still holds an update")
	}
	if _, ok := st.Get(4, sec(1)); !ok {
		t.Fatal("lease 4 lost its update")
	}
	if ids := st.LeaseIDs(); len(ids) != 1 || ids[0] != 4 {
		t.Fatalf("LeaseIDs = %v, want [4]", ids)
	}
}

func TestSecretUpdateGetOfMissingIsEmpty(t *testing.T) {
	st := NewSecretUpdateStore()
	if pending, ok := st.Get(1, sec(1)); ok || pending.Version != 0 || pending.Envelope != nil {
		t.Fatalf("missing Get = (%+v, %v)", pending, ok)
	}
}
