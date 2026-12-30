package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"testing"
	"time"
)

type fakeBackend struct {
	configured, attached, detached, revoked []PeerConfig
	failAttach, failDetach, failRevoke      bool
}

func (f *fakeBackend) Configure(_ context.Context, p PeerConfig) error {
	f.configured = append(f.configured, p)
	return nil
}
func (f *fakeBackend) AttachNamespace(_ context.Context, p PeerConfig) error {
	if f.failAttach {
		return errors.New("namespace unavailable")
	}
	f.attached = append(f.attached, p)
	return nil
}
func (f *fakeBackend) DetachNamespace(_ context.Context, p PeerConfig) error {
	f.detached = append(f.detached, p)
	if f.failDetach {
		return errors.New("no such container")
	}
	return nil
}
func (f *fakeBackend) Revoke(_ context.Context, p PeerConfig) error {
	if f.failRevoke {
		return errors.New("interface busy")
	}
	f.revoked = append(f.revoked, p)
	return nil
}

func manager(t *testing.T, backend *fakeBackend) *Manager {
	t.Helper()
	m, err := NewManager(backend, 51820, 51821)
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return time.Unix(100, 0) }
	return m
}
func request() Request {
	return Request{WorkloadID: "workload-1", LeaseID: "42", ContainerID: "container-1", ExpiresAt: time.Unix(200, 0), AllowedIPs: []string{"10.254.0.1/32"}}
}

func TestAllocateRequiresLiveLeaseAndNeverExposesPrivateKey(t *testing.T) {
	b := &fakeBackend{}
	m := manager(t, b)
	if _, err := m.Allocate(context.Background(), Request{WorkloadID: "w", LeaseID: "l", ContainerID: "c", ExpiresAt: time.Unix(99, 0)}); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("expected expired lease, got %v", err)
	}
	a, err := m.Allocate(context.Background(), request())
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicKey == "" || a.Port != 51820 || a.WorkloadID != "workload-1" {
		t.Fatalf("invalid allocation: %+v", a)
	}
	if len(b.configured[0].PrivateKey) != 32 {
		t.Fatal("backend did not receive a key")
	}
	if string(b.configured[0].PrivateKey) == a.PublicKey {
		t.Fatal("private key leaked into public allocation")
	}
}

func TestPortConflictAndIdempotence(t *testing.T) {
	b := &fakeBackend{}
	m := manager(t, b)
	first, err := m.Allocate(context.Background(), request())
	if err != nil {
		t.Fatal(err)
	}
	secondRequest := request()
	secondRequest.WorkloadID = "workload-2"
	secondRequest.LeaseID = "43"
	secondRequest.ContainerID = "container-2"
	second, err := m.Allocate(context.Background(), secondRequest)
	if err != nil {
		t.Fatal(err)
	}
	if first.Port == second.Port {
		t.Fatal("allocated conflicting WireGuard ports")
	}
	thirdRequest := request()
	third, err := m.Allocate(context.Background(), thirdRequest)
	if err != nil {
		t.Fatal(err)
	}
	if third.PublicKey != first.PublicKey || len(b.configured) != 2 {
		t.Fatal("same lease must be idempotent")
	}
	thirdRequest.WorkloadID = "workload-3"
	thirdRequest.LeaseID = "44"
	thirdRequest.ContainerID = "container-3"
	if _, err := m.Allocate(context.Background(), thirdRequest); !errors.Is(err, ErrPortExhausted) {
		t.Fatalf("expected exhausted range, got %v", err)
	}
}

func TestAttachFailureRollsBackAndRotateRevokesOldPeer(t *testing.T) {
	b := &fakeBackend{failAttach: true}
	m := manager(t, b)
	if _, err := m.Allocate(context.Background(), request()); err == nil {
		t.Fatal("expected namespace attach failure")
	}
	if len(b.revoked) != 1 {
		t.Fatalf("failed attach must revoke configured peer, got %d", len(b.revoked))
	}
	b.failAttach = false
	a, err := m.Allocate(context.Background(), request())
	if err != nil {
		t.Fatal(err)
	}
	rotated := request()
	rotated.ExpiresAt = time.Unix(300, 0)
	before := len(b.revoked)
	beforeKey := a.PublicKey
	next, err := m.Rotate(context.Background(), rotated)
	if err != nil {
		t.Fatal(err)
	}
	if next.PublicKey == beforeKey || len(b.revoked) != before+1 {
		t.Fatal("rotation did not revoke and replace peer")
	}
}

func TestRevokeIsIdempotentAndDetachesNamespace(t *testing.T) {
	b := &fakeBackend{}
	m := manager(t, b)
	if _, err := m.Allocate(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(context.Background(), "workload-1"); err != nil {
		t.Fatal(err)
	}
	if len(b.detached) != 1 || len(b.revoked) != 1 {
		t.Fatalf("unexpected teardown: detached=%d revoked=%d", len(b.detached), len(b.revoked))
	}
	if err := m.Revoke(context.Background(), "workload-1"); err != nil {
		t.Fatal(err)
	}
	if len(b.detached) != 1 || len(b.revoked) != 1 {
		t.Fatal("revoke must be idempotent")
	}
}

func TestCommandBackendKeepsPrivateKeyOutOfArgumentsAndLogs(t *testing.T) {
	var args []string
	var captured []byte
	b := &CommandBackend{Interface: "wg0", Runner: func(_ context.Context, _ string, commandArgs ...string) ([]byte, error) {
		args = append([]string(nil), commandArgs...)
		for i, value := range commandArgs {
			if value == "private-key" && i+1 < len(commandArgs) {
				data, err := os.ReadFile(commandArgs[i+1])
				if err != nil {
					return nil, err
				}
				captured = data
			}
		}
		return []byte("ignored command output"), nil
	}}
	private := []byte("01234567890123456789012345678901")
	config := PeerConfig{Allocation: Allocation{PublicKey: "public", Port: 51820}, PrivateKey: private, AllowedIPs: []string{"10.254.0.1/32"}}
	if err := b.Configure(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	for _, arg := range args {
		if string(private) == arg {
			t.Fatal("private key passed as command argument")
		}
	}
	if string(captured) != base64.StdEncoding.EncodeToString(private) {
		t.Fatal("backend did not receive the private key through the protected file, as the base64 text wg reads")
	}
}

// the container ID reaches the helper after "--" and only in Docker's form.
func TestAttachPassesTheContainerIDAfterSeparatorAndRefusesOtherForms(t *testing.T) {
	var args []string
	b := &CommandBackend{Interface: "wg0", Runner: func(_ context.Context, _ string, commandArgs ...string) ([]byte, error) {
		args = append([]string(nil), commandArgs...)
		return nil, nil
	}}
	if err := b.AttachNamespace(context.Background(), PeerConfig{ContainerID: "3f2a9c", Allocation: Allocation{Address: "10.254.0.5"}}); err != nil {
		t.Fatal(err)
	}
	if len(args) < 2 || args[0] != "--" || args[1] != "3f2a9c" {
		t.Fatalf("container ID must follow --, got %v", args)
	}
	for _, bad := range []string{"-x", "a b", "a;rm", ""} {
		if err := b.AttachNamespace(context.Background(), PeerConfig{ContainerID: bad}); err == nil {
			t.Fatalf("container ID %q must be refused", bad)
		}
	}
}

// --- ADR-035 §1: AttachWithAllowedIPs -- a Neutron port's fixed_ip
// overrides Attach's own overlayAddress(0) placeholder.

func TestAttachUsesThePlaceholderAddressUnchanged(t *testing.T) {
	// Regression guard: Attach's exact pre-ADR-035 behavior (including its
	// own overlayAddress(0) placeholder quirk, ADR-035 §1's own Context
	// section) must be completely unaffected by AttachWithAllowedIPs
	// existing at all.
	b := &fakeBackend{}
	m := manager(t, b)

	if err := m.Attach(context.Background(), "workload-1", "42", "container-1", time.Unix(200, 0)); err != nil {
		t.Fatal(err)
	}

	if len(b.configured) != 1 {
		t.Fatalf("expected exactly 1 Configure call, got %d", len(b.configured))
	}
	if got := b.configured[0].AllowedIPs; len(got) != 1 || got[0] != overlayAddress(0) {
		t.Fatalf("Attach must keep using overlayAddress(0) unchanged, got %v", got)
	}
}

func TestAttachWithAllowedIPsOverridesTheAddressWhenProvided(t *testing.T) {
	b := &fakeBackend{}
	m := manager(t, b)

	if err := m.AttachWithAllowedIPs(context.Background(), "workload-1", "42", "container-1", time.Unix(200, 0), []string{"10.50.0.7/32"}); err != nil {
		t.Fatal(err)
	}

	if len(b.configured) != 1 {
		t.Fatalf("expected exactly 1 Configure call, got %d", len(b.configured))
	}
	if got := b.configured[0].AllowedIPs; len(got) != 1 || got[0] != "10.50.0.7/32" {
		t.Fatalf("expected AllowedIPs=[10.50.0.7/32], got %v", got)
	}
}

func TestAttachWithAllowedIPsFallsBackToThePlaceholderWhenEmpty(t *testing.T) {
	// A nil/empty allowedIPs must reproduce Attach's exact existing
	// behavior -- the backward-compatibility guarantee for every
	// workload with no bound Neutron port.
	b := &fakeBackend{}
	m := manager(t, b)

	if err := m.AttachWithAllowedIPs(context.Background(), "workload-1", "42", "container-1", time.Unix(200, 0), nil); err != nil {
		t.Fatal(err)
	}

	if got := b.configured[0].AllowedIPs; len(got) != 1 || got[0] != overlayAddress(0) {
		t.Fatalf("an empty override must fall back to overlayAddress(0), got %v", got)
	}
}

// A workload that runs again has a new network namespace, and sometimes a new
// container: the orchestrator attaches it before RUNNING, whatever the manager
// still holds from before.
func TestAttachReplacesThePeerOfAWorkloadThatRunsAgain(t *testing.T) {
	ctx := context.Background()
	until := time.Unix(200, 0)
	for name, step := range map[string]struct {
		container  string
		failDetach bool
	}{
		"the same container, started again":   {container: "container-1"},
		"another container, the old one gone": {container: "container-2", failDetach: true},
	} {
		t.Run(name, func(t *testing.T) {
			b := &fakeBackend{}
			m := manager(t, b)
			if err := m.Attach(ctx, "workload-1", "42", "container-1", until); err != nil {
				t.Fatal(err)
			}
			b.failDetach = step.failDetach
			if err := m.AttachWithAllowedIPs(ctx, "workload-1", "42", step.container, until, []string{"10.61.0.9/32"}); err != nil {
				t.Fatal(err)
			}
			if len(b.attached) != 2 || b.attached[1].ContainerID != step.container || b.attached[1].AllowedIPs[0] != "10.61.0.9/32" {
				t.Fatalf("attached = %+v, want a second attachment, to %s", b.attached, step.container)
			}
			if len(b.revoked) != 1 || b.revoked[0].PublicKey != b.attached[0].PublicKey || b.attached[1].PublicKey == b.attached[0].PublicKey {
				t.Fatal("the old peer must be removed, and the new one has its own key")
			}
			if len(m.peers) != 1 {
				t.Fatalf("peers = %d, want 1", len(m.peers))
			}
		})
	}
}

func TestAttachKeepsThePeerItCannotRemoveAndAnotherLeasesPeer(t *testing.T) {
	ctx := context.Background()
	until := time.Unix(200, 0)
	b := &fakeBackend{}
	m := manager(t, b)
	if err := m.Attach(ctx, "workload-1", "42", "container-1", until); err != nil {
		t.Fatal(err)
	}
	if err := m.Attach(ctx, "workload-1", "43", "container-2", until); err == nil || len(b.revoked) != 0 {
		t.Fatalf("another lease: err = %v, revoked = %d", err, len(b.revoked))
	}
	b.failRevoke = true
	if err := m.Attach(ctx, "workload-1", "42", "container-2", until); err == nil {
		t.Fatal("a peer that stays must fail the attachment")
	}
	if len(b.attached) != 1 || len(m.peers) != 1 {
		t.Fatal("the peer that stays must stay known, so that it is removed later")
	}
}
