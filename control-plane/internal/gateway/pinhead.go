package gateway

import "context"

// WithFinalizedHead pins the finalized head (its hash, as the RPC layer names it) to
// ctx. A chain reader that finds a pinned head reads at it, so every read of one
// decision sees the same block (ADR-069 Amendment 3, one block for key, lease and
// challenge).
func WithFinalizedHead(ctx context.Context, hash string) context.Context {
	return context.WithValue(ctx, pinnedHeadKey{}, hash)
}

// PinnedHead returns the head pinned to ctx, if any.
func PinnedHead(ctx context.Context) (string, bool) {
	hash, ok := ctx.Value(pinnedHeadKey{}).(string)
	return hash, ok && hash != ""
}

type pinnedHeadKey struct{}
