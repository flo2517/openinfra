package userauth

import (
	"context"
	"strings"
)

// WildcardScope is the scope entry that grants every subject. It is never
// granted by default: a key gets it only when an operator asks for it.
const WildcardScope = "*"

type subjectScopeKey struct{}

// WithSubjectScope carries an authenticated key's subject scope into a
// handler. The stream interceptor sets it, so a handler never reads a scope
// the caller states in the request.
func WithSubjectScope(ctx context.Context, scope []string) context.Context {
	return context.WithValue(ctx, subjectScopeKey{}, scope)
}

// SubjectScopeFrom returns the scope the interceptor set, or nil, which grants
// nothing.
func SubjectScopeFrom(ctx context.Context) []string {
	scope, _ := ctx.Value(subjectScopeKey{}).([]string)
	return scope
}

// ScopeAllows reports whether scope grants access to one subject. An empty
// scope grants nothing. An entry is "*" (every subject), "<subject_type>"
// (every subject of that type), or "<subject_type>:<subject_id>" (one subject).
func ScopeAllows(scope []string, subjectType, subjectID string) bool {
	for _, entry := range scope {
		if entry == WildcardScope {
			return true
		}
		entryType, entryID, hasID := strings.Cut(entry, ":")
		if entryType != subjectType {
			continue
		}
		if !hasID || entryID == subjectID {
			return true
		}
	}
	return false
}

// WildcardAPIKey is an active key whose scope still includes the wildcard. The
// admin list uses it to find keys that can be narrowed.
type WildcardAPIKey struct {
	KeyID        string
	UserID       string
	SubjectScope []string
}
