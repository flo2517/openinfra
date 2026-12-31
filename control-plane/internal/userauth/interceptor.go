package userauth

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// protectedMethods are the user-facing RPCs on ControlPlaneService that
// require an authenticated tenant. BeginJoin/CompleteJoin/ReportHeartbeat
// are provider-originated and keep their own Ed25519 challenge-signature
// auth (internal/providerjoin) -- deliberately not gated here.
var protectedMethods = map[string]bool{
	"/openinfra.controlplane.v1.ControlPlaneService/SubmitWorkload": true,
	"/openinfra.controlplane.v1.ControlPlaneService/GetWorkload":    true,
	"/openinfra.controlplane.v1.ControlPlaneService/StopWorkload":   true,
}

// RateLimiter is satisfied by internal/ratelimit.RedisLimiter; kept as an
// interface here so userauth doesn't depend on Redis directly.
type RateLimiter interface {
	// Allow reports whether another request identified by key is
	// permitted within the current window.
	Allow(ctx context.Context, key string) (bool, error)
}

// correlationHeader is the metadata key clients may set to correlate a
// request across logs; if absent, the interceptor mints one so every call
// -- including unauthenticated denials -- is traceable end to end (the
// "audit-safe correlation IDs" acceptance criterion applies to denials
// too, not just successes).
const correlationHeader = "x-correlation-id"

type correlationIDKeyType int

const correlationIDKey correlationIDKeyType = 0

// CorrelationIDFromContext returns the correlation ID assigned to this
// call, for handlers/log lines that want to include it.
func CorrelationIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(correlationIDKey).(string)
	return id
}

// defaultCallDeadline bounds how long a protected RPC may run when the
// caller supplied no deadline of its own -- a client that never times out
// should not be able to hold a server-side goroutine (and a Postgres
// connection) open indefinitely.
const defaultCallDeadline = 30 * time.Second

// NewUnaryInterceptor builds the single interceptor wired into the Control
// Plane's gRPC server. It assigns a correlation ID to every call, and for
// protectedMethods additionally: requires a valid, unexpired, unrevoked
// bearer API key (Authenticate never sees or logs the raw key -- only its
// hash), enforces a default deadline, and applies a per-user rate limit.
func NewUnaryInterceptor(repository Repository, limiter RateLimiter) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, correlationID := withCorrelationID(ctx)

		if !protectedMethods[info.FullMethod] {
			return handler(ctx, req)
		}

		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, defaultCallDeadline)
			defer cancel()
		}

		user, projectID, err := authenticateScoped(ctx, repository)
		if err != nil {
			slog.Warn("userauth: rejected unauthenticated request", "method", info.FullMethod, "correlation_id", correlationID, "error", err)
			return nil, err
		}
		// A project-scoped credential is refused on every console RPC. The
		// console and workloadctl use unscoped credentials.
		if projectID != nil {
			return nil, status.Error(codes.PermissionDenied, "a project-scoped credential cannot call this method")
		}

		if limiter != nil {
			allowed, limitErr := limiter.Allow(ctx, user.UserID)
			if limitErr != nil {
				slog.Error("userauth: rate limiter unavailable; failing closed", "method", info.FullMethod, "correlation_id", correlationID, "error", limitErr)
				return nil, status.Error(codes.Unavailable, "rate limiter unavailable")
			}
			if !allowed {
				return nil, status.Error(codes.ResourceExhausted, "rate limit exceeded")
			}
		}

		ctx = WithUserID(ctx, user.UserID)
		return handler(ctx, req)
	}
}

// protectedStreamMethods are the streaming RPCs that require an
// authenticated caller, mapped to the minimum role that may open them.
// SubscribeEvents (ADR-039 §10's witness export surface) is deliberately
// NOT open to the default tenant role: the event log carries every
// workload's lifecycle transitions (states, container IDs, error
// messages, provider identity), so a witness credential -- the API key a
// stream is opened with -- must be an operator-granted one
// (cmd/controlplane-admin's grant-role, ADR-016's role model), never a
// tenant's self-service key. Without this, any enrolled Provider Agent's
// mTLS identity alone (which the transport layer does require, but which
// every provider holds) could read any subject's full history.
var protectedStreamMethods = map[string]string{
	"/openinfra.controlplane.v1.ControlPlaneService/SubscribeEvents": RoleOperatorReadOnly,
}

// NewStreamInterceptor builds the streaming twin of NewUnaryInterceptor:
// same correlation-ID assignment, same Bearer-key authentication, same
// per-user rate limit (checked once per stream establishment -- a
// long-lived witness stream is one logical request, not one per event),
// for protectedStreamMethods. Two deliberate differences from the unary
// interceptor, both because a stream's lifetime is not an RPC's:
//   - No default call deadline. unary's 30s bound exists so a client
//     cannot pin a server goroutine open indefinitely on a request/response
//     call; a witness catch-up stream legitimately runs long (up to
//     eventExportLimit events), and the client can still set its own
//     deadline via gRPC metadata. The per-message work stays bounded by
//     ExportSubject's own limit.
//   - Role gating via protectedStreamMethods' minimum-role values, which
//     the unary surface has no use for.
//
// Unprotected streaming methods pass through untouched, exactly like
// unprotected unary methods.
func NewStreamInterceptor(repository Repository, limiter RateLimiter) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, correlationID := withCorrelationID(ss.Context())

		minimumRole, protected := protectedStreamMethods[info.FullMethod]
		if !protected {
			return handler(srv, ss)
		}

		user, projectID, err := authenticateScoped(ctx, repository)
		if err != nil {
			slog.Warn("userauth: rejected unauthenticated stream", "method", info.FullMethod, "correlation_id", correlationID, "error", err)
			return err
		}

		if !RoleSatisfies(user.Role, minimumRole) {
			slog.Warn("userauth: rejected stream from insufficient role", "method", info.FullMethod, "correlation_id", correlationID, "role", user.Role, "required_minimum", minimumRole)
			return status.Error(codes.PermissionDenied, "this RPC requires an operator credential")
		}

		// An operator stream is not limited to one project: a credential that
		// carries a project scope cannot open it, whatever the user's role.
		if projectID != nil && isOperatorRole(minimumRole) {
			slog.Warn("userauth: rejected operator stream from a project-scoped credential", "method", info.FullMethod, "correlation_id", correlationID)
			return status.Error(codes.PermissionDenied, "this RPC requires an operator credential that is not limited to a project")
		}

		if limiter != nil {
			allowed, limitErr := limiter.Allow(ctx, user.UserID)
			if limitErr != nil {
				slog.Error("userauth: rate limiter unavailable; failing closed", "method", info.FullMethod, "correlation_id", correlationID, "error", limitErr)
				return status.Error(codes.Unavailable, "rate limiter unavailable")
			}
			if !allowed {
				return status.Error(codes.ResourceExhausted, "rate limit exceeded")
			}
		}

		ctx = WithUserID(ctx, user.UserID)
		ctx = WithSubjectScope(ctx, user.SubjectScope)
		return handler(srv, wrappedServerStream{ServerStream: ss, ctx: ctx})
	}
}

// wrappedServerStream carries the authenticated user's context into the
// handler: grpc.ServerStream exposes no way to swap the context the
// handler sees, so the interceptor wraps it -- the same technique the
// unary interceptor needs no equivalent of because it controls the
// handler's context argument directly.
type wrappedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w wrappedServerStream) Context() context.Context { return w.ctx }

func authenticate(ctx context.Context, repository Repository) (User, error) {
	user, _, err := authenticateScoped(ctx, repository)
	return user, err
}

// authenticateScoped is authenticate plus the presented key's project scope:
// nil for an unscoped credential.
func authenticateScoped(ctx context.Context, repository Repository) (User, *string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return User{}, nil, status.Error(codes.Unauthenticated, "authorization metadata is required")
	}
	values := md.Get("authorization")
	if len(values) != 1 {
		return User{}, nil, status.Error(codes.Unauthenticated, "exactly one authorization header is required")
	}
	const schemePrefix = "Bearer "
	if !strings.HasPrefix(values[0], schemePrefix) {
		return User{}, nil, status.Error(codes.Unauthenticated, "authorization header must use the Bearer scheme")
	}
	raw := strings.TrimPrefix(values[0], schemePrefix)
	if raw == "" {
		return User{}, nil, status.Error(codes.Unauthenticated, "bearer token must not be empty")
	}
	user, projectID, err := repository.AuthenticateScoped(ctx, HashAPIKey(raw))
	if err != nil {
		// ErrInvalidKey and any repository-level failure are surfaced
		// identically to the caller -- an unreachable Postgres must not
		// look distinguishable from a wrong key to a client probing for
		// which case it hit.
		return User{}, nil, status.Error(codes.Unauthenticated, "invalid or expired API key")
	}
	return user, projectID, nil
}

func withCorrelationID(ctx context.Context) (context.Context, string) {
	id := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if values := md.Get(correlationHeader); len(values) == 1 {
			if parsed, err := uuid.Parse(values[0]); err == nil {
				id = parsed.String()
			}
		}
	}
	if id == "" {
		id = uuid.NewString()
	}
	if err := grpc.SetHeader(ctx, metadata.Pairs(correlationHeader, id)); err != nil {
		slog.Debug("userauth: failed to echo correlation id header", "error", err)
	}
	return context.WithValue(ctx, correlationIDKey, id), id
}

// isOperatorRole reports whether a minimum role is an operator tier.
func isOperatorRole(role string) bool {
	return role == RoleOperatorReadOnly || role == RoleOperatorAdmin
}
