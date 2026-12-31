package userauth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/userauth"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type fakeRepository struct {
	users map[[32]byte]userauth.User
	// scoped maps a key's hash to the project it is limited to.
	scoped map[[32]byte]string
	err    error
}

func (r fakeRepository) CreateUser(context.Context, string) (userauth.User, error) { panic("unused") }
func (r fakeRepository) CreateAPIKey(context.Context, string) (userauth.APIKey, error) {
	panic("unused")
}
func (r fakeRepository) CreateAPIKeyWithExpiry(context.Context, string, *time.Time) (userauth.APIKey, error) {
	panic("unused")
}
func (r fakeRepository) CreateAPIKeyForProject(context.Context, string, string, *time.Time) (userauth.APIKey, error) {
	panic("unused")
}
func (r fakeRepository) RevokeAPIKey(context.Context, string) error         { panic("unused") }
func (r fakeRepository) RevokeAPIKeyByHash(context.Context, [32]byte) error { panic("unused") }
func (r fakeRepository) SetRole(context.Context, string, string) error      { panic("unused") }
func (r fakeRepository) Authenticate(ctx context.Context, hash [32]byte) (userauth.User, error) {
	user, _, err := r.AuthenticateScoped(ctx, hash)
	return user, err
}
func (r fakeRepository) AuthenticateScoped(_ context.Context, hash [32]byte) (userauth.User, *string, error) {
	if r.err != nil {
		return userauth.User{}, nil, r.err
	}
	user, ok := r.users[hash]
	if !ok {
		return userauth.User{}, nil, userauth.ErrInvalidKey
	}
	if project, scoped := r.scoped[hash]; scoped {
		return user, &project, nil
	}
	return user, nil, nil
}

type fakeLimiter struct {
	allow bool
	err   error
	calls []string
}

func (l *fakeLimiter) Allow(_ context.Context, key string) (bool, error) {
	l.calls = append(l.calls, key)
	return l.allow, l.err
}

const rawKey = "oiu_test-key"

func newTestRepository() fakeRepository {
	user := userauth.User{UserID: "user-1"}
	return fakeRepository{users: map[[32]byte]userauth.User{userauth.HashAPIKey(rawKey): user}}
}

func handlerRecordingContext(t *testing.T, ctx *context.Context) grpc.UnaryHandler {
	return func(handlerCtx context.Context, req any) (any, error) {
		*ctx = handlerCtx
		return "ok", nil
	}
}

func callWith(t *testing.T, interceptor grpc.UnaryServerInterceptor, method string, md metadata.MD) (any, error, context.Context) {
	t.Helper()
	ctx := metadata.NewIncomingContext(context.Background(), md)
	var handlerCtx context.Context
	resp, err := interceptor(ctx, "req", &grpc.UnaryServerInfo{FullMethod: method}, handlerRecordingContext(t, &handlerCtx))
	return resp, err, handlerCtx
}

func TestInterceptorAcceptsAValidBearerKeyAndInjectsUserID(t *testing.T) {
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Bearer "+rawKey)

	resp, err, handlerCtx := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/SubmitWorkload", md)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if resp != "ok" {
		t.Fatalf("unexpected response %v", resp)
	}
	userID, ok := userauth.UserIDFromContext(handlerCtx)
	if !ok || userID != "user-1" {
		t.Fatalf("UserIDFromContext() = %q, %v, want user-1, true", userID, ok)
	}
}

func TestInterceptorRejectsMissingAuthorizationMetadata(t *testing.T) {
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), &fakeLimiter{allow: true})
	_, err, _ := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/GetWorkload", metadata.MD{})
	assertCode(t, err, codes.Unauthenticated)
}

func TestInterceptorRejectsAWrongScheme(t *testing.T) {
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Basic "+rawKey)
	_, err, _ := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/GetWorkload", md)
	assertCode(t, err, codes.Unauthenticated)
}

func TestInterceptorRejectsAnInvalidKey(t *testing.T) {
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Bearer oiu_wrong-key")
	_, err, _ := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/GetWorkload", md)
	assertCode(t, err, codes.Unauthenticated)
}

func TestInterceptorFailsClosedWhenTheRepositoryErrors(t *testing.T) {
	repository := fakeRepository{err: errors.New("connection refused")}
	interceptor := userauth.NewUnaryInterceptor(repository, &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Bearer "+rawKey)
	_, err, _ := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/GetWorkload", md)
	assertCode(t, err, codes.Unauthenticated)
}

func TestInterceptorSkipsAuthForUnprotectedMethods(t *testing.T) {
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), &fakeLimiter{allow: true})
	resp, err, handlerCtx := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat", metadata.MD{})
	if err != nil {
		t.Fatalf("expected an unprotected method to bypass auth entirely, got %v", err)
	}
	if resp != "ok" {
		t.Fatalf("unexpected response %v", resp)
	}
	if _, ok := userauth.UserIDFromContext(handlerCtx); ok {
		t.Fatal("expected no user ID to be injected for an unprotected method")
	}
}

func TestInterceptorEnforcesTheRateLimitAfterAuthentication(t *testing.T) {
	limiter := &fakeLimiter{allow: false}
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), limiter)
	md := metadata.Pairs("authorization", "Bearer "+rawKey)
	_, err, _ := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/SubmitWorkload", md)
	assertCode(t, err, codes.ResourceExhausted)
	if len(limiter.calls) != 1 || limiter.calls[0] != "user-1" {
		t.Fatalf("expected the rate limiter to be checked once with the authenticated user ID, got %v", limiter.calls)
	}
}

func TestInterceptorFailsClosedWhenTheRateLimiterErrors(t *testing.T) {
	limiter := &fakeLimiter{err: errors.New("redis unavailable")}
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), limiter)
	md := metadata.Pairs("authorization", "Bearer "+rawKey)
	_, err, _ := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/SubmitWorkload", md)
	assertCode(t, err, codes.Unavailable)
}

func TestInterceptorGeneratesACorrelationIDWhenNoneIsSupplied(t *testing.T) {
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), &fakeLimiter{allow: true})
	_, err, handlerCtx := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat", metadata.MD{})
	if err != nil {
		t.Fatal(err)
	}
	if userauth.CorrelationIDFromContext(handlerCtx) == "" {
		t.Fatal("expected a correlation ID to be assigned even for an unprotected, unauthenticated call")
	}
}

func TestInterceptorPreservesAClientSuppliedCorrelationID(t *testing.T) {
	interceptor := userauth.NewUnaryInterceptor(newTestRepository(), &fakeLimiter{allow: true})
	const supplied = "11111111-1111-1111-1111-111111111111"
	md := metadata.Pairs("x-correlation-id", supplied)
	_, err, handlerCtx := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/ReportHeartbeat", md)
	if err != nil {
		t.Fatal(err)
	}
	if got := userauth.CorrelationIDFromContext(handlerCtx); got != supplied {
		t.Fatalf("CorrelationIDFromContext() = %q, want the client-supplied %q", got, supplied)
	}
}

func assertCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	if got := status.Code(err); got != want {
		t.Fatalf("status code = %v, want %v (error: %v)", got, want, err)
	}
}

// --- NewStreamInterceptor (ADR-039 §10's SubscribeEvents auth surface) ---

const subscribeEventsMethod = "/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents"

// fakeStreamServerStream is the minimal grpc.ServerStream a stream
// interceptor test needs: the interceptors under test read Context(), and
// the handler under test is a stub recording the context it was reached
// with.
type fakeStreamServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeStreamServerStream) Context() context.Context { return f.ctx }

func callStreamWith(t *testing.T, interceptor grpc.StreamServerInterceptor, method string, md metadata.MD) error {
	t.Helper()
	ctx := metadata.NewIncomingContext(context.Background(), md)
	stream := &fakeStreamServerStream{ctx: ctx}
	return interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: method},
		func(_ interface{}, _ grpc.ServerStream) error { return nil })
}

func repositoryWithRole(role string) fakeRepository {
	user := userauth.User{UserID: "user-1", Role: role}
	return fakeRepository{users: map[[32]byte]userauth.User{userauth.HashAPIKey(rawKey): user}}
}

func TestStreamInterceptorAcceptsAnOperatorKeyAndInjectsUserID(t *testing.T) {
	repo := repositoryWithRole(userauth.RoleOperatorReadOnly)
	interceptor := userauth.NewStreamInterceptor(repo, &fakeLimiter{allow: true})
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+rawKey))
	var handlerCtx context.Context
	stream := &fakeStreamServerStream{ctx: ctx}
	err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: subscribeEventsMethod},
		func(_ interface{}, ss grpc.ServerStream) error {
			handlerCtx = ss.Context()
			return nil
		})
	userID, ok := userauth.UserIDFromContext(handlerCtx)
	if err != nil {
		t.Fatalf("an operator_readonly key must be allowed to open SubscribeEvents: %v", err)
	}
	if !ok || userID != "user-1" {
		t.Fatalf("UserIDFromContext() = %q, %v, want user-1, true", userID, ok)
	}
}

func TestStreamInterceptorRejectsATenantKeyWithPermissionDenied(t *testing.T) {
	repo := repositoryWithRole(userauth.RoleTenant)
	interceptor := userauth.NewStreamInterceptor(repo, &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Bearer "+rawKey)
	assertCode(t, callStreamWith(t, interceptor, subscribeEventsMethod, md), codes.PermissionDenied)
}

func TestStreamInterceptorFailsClosedOnAnUnknownRole(t *testing.T) {
	repo := repositoryWithRole("something_new")
	interceptor := userauth.NewStreamInterceptor(repo, &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Bearer "+rawKey)
	assertCode(t, callStreamWith(t, interceptor, subscribeEventsMethod, md), codes.PermissionDenied)
}

func TestStreamInterceptorRejectsMissingAuthorization(t *testing.T) {
	repo := repositoryWithRole(userauth.RoleOperatorAdmin)
	interceptor := userauth.NewStreamInterceptor(repo, &fakeLimiter{allow: true})
	assertCode(t, callStreamWith(t, interceptor, subscribeEventsMethod, metadata.MD{}), codes.Unauthenticated)
}

func TestStreamInterceptorEnforcesTheRateLimitOncePerStream(t *testing.T) {
	repo := repositoryWithRole(userauth.RoleOperatorAdmin)
	limiter := &fakeLimiter{allow: false}
	interceptor := userauth.NewStreamInterceptor(repo, limiter)
	md := metadata.Pairs("authorization", "Bearer "+rawKey)
	assertCode(t, callStreamWith(t, interceptor, subscribeEventsMethod, md), codes.ResourceExhausted)
	if len(limiter.calls) != 1 {
		t.Fatalf("rate limiter checked %d times for one stream, want exactly 1 (a stream is one logical request)", len(limiter.calls))
	}
}

func TestStreamInterceptorFailsClosedWhenTheRateLimiterErrors(t *testing.T) {
	repo := repositoryWithRole(userauth.RoleOperatorAdmin)
	interceptor := userauth.NewStreamInterceptor(repo, &fakeLimiter{err: errors.New("redis down")})
	md := metadata.Pairs("authorization", "Bearer "+rawKey)
	assertCode(t, callStreamWith(t, interceptor, subscribeEventsMethod, md), codes.Unavailable)
}

func TestStreamInterceptorSkipsAuthForUnprotectedStreams(t *testing.T) {
	repo := repositoryWithRole("")
	interceptor := userauth.NewStreamInterceptor(repo, &fakeLimiter{allow: false})
	err := callStreamWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/SomeFutureStream", metadata.MD{})
	if err != nil {
		t.Fatalf("an unprotected streaming method must pass through untouched: %v", err)
	}
}

const streamMethod = "/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents"

type recordingStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s recordingStream) Context() context.Context { return s.ctx }

// streamCall runs the stream interceptor for SubscribeEvents with the given
// authorization metadata, and reports the error and whether the handler ran.
func streamCall(t *testing.T, repository userauth.Repository, rawBearer string) (error, bool) {
	t.Helper()
	interceptor := userauth.NewStreamInterceptor(repository, &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Bearer "+rawBearer)
	ctx := metadata.NewIncomingContext(context.Background(), md)
	called := false
	err := interceptor(nil, recordingStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: streamMethod}, func(any, grpc.ServerStream) error {
		called = true
		return nil
	})
	return err, called
}

func repositoryWithKey(role string, project string) fakeRepository {
	hash := userauth.HashAPIKey(rawKey)
	repository := fakeRepository{users: map[[32]byte]userauth.User{hash: {UserID: "operator-1", Role: role}}}
	if project != "" {
		repository.scoped = map[[32]byte]string{hash: project}
	}
	return repository
}

func TestAnUnscopedOperatorOpensTheEventStream(t *testing.T) {
	err, called := streamCall(t, repositoryWithKey(userauth.RoleOperatorReadOnly, ""), rawKey)
	if err != nil || !called {
		t.Fatalf("unscoped operator: err=%v called=%v, want the stream to open", err, called)
	}
}

func TestAProjectScopedOperatorCannotOpenTheEventStream(t *testing.T) {
	err, called := streamCall(t, repositoryWithKey(userauth.RoleOperatorAdmin, "project-1"), rawKey)
	assertCode(t, err, codes.PermissionDenied)
	if called {
		t.Fatal("a project-scoped operator reached the stream handler")
	}
}

func TestAProjectScopedCredentialCannotCallAProtectedUnaryMethod(t *testing.T) {
	hash := userauth.HashAPIKey(rawKey)
	repository := fakeRepository{
		users:  map[[32]byte]userauth.User{hash: {UserID: "user-1"}},
		scoped: map[[32]byte]string{hash: "project-1"},
	}
	interceptor := userauth.NewUnaryInterceptor(repository, &fakeLimiter{allow: true})
	md := metadata.Pairs("authorization", "Bearer "+rawKey)

	_, err, handlerCtx := callWith(t, interceptor, "/openinfra.controlplane.v1.ControlPlaneService/SubmitWorkload", md)
	assertCode(t, err, codes.PermissionDenied)
	if handlerCtx != nil {
		t.Fatal("a project-scoped credential reached the unary handler")
	}
}
