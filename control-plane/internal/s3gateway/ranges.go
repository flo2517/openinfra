package s3gateway

// The conditions a GetObject may carry: the Range and If-Match headers AWS
// clients send by default to download a large object in pieces.

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/openinfra/network/pkg/tenantobjects"
)

var (
	errPreconditionFailed = &apiError{http.StatusPreconditionFailed, "PreconditionFailed", "the object does not match If-Match"}
	errInvalidRange       = &apiError{http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "the range is not inside the object"}
)

// matches reports whether the object is the one the request's If-Match names.
func matches(r *http.Request, object tenantobjects.Object) bool {
	want := r.Header.Get("If-Match")
	return want == "" || want == "*" || strings.Trim(want, `"`) == strings.Trim(etag(object), `"`)
}

// parseRange reads one byte range of an object of size bytes: "bytes=a-b",
// "bytes=a-" or "bytes=-n". partial is false without a range. Anything else,
// several ranges included, is refused rather than answered with more.
func parseRange(header string, size uint64) (offset, length uint64, partial bool, refused *apiError) {
	if header == "" {
		return 0, 0, false, nil
	}
	spec, ok := strings.CutPrefix(header, "bytes=")
	first, last, dash := strings.Cut(spec, "-")
	if !ok || !dash || strings.Contains(spec, ",") {
		return 0, 0, false, errNotImplemented("this Range is not supported: one range of bytes is")
	}
	number := func(value string) (uint64, bool) {
		n, err := strconv.ParseUint(value, 10, 63)
		return n, err == nil
	}
	if first == "" {
		suffix, ok := number(last)
		if !ok || suffix == 0 || size == 0 {
			return 0, 0, false, errInvalidRange
		}
		suffix = min(suffix, size)
		return size - suffix, suffix, true, nil
	}
	from, ok := number(first)
	if !ok || from >= size {
		return 0, 0, false, errInvalidRange
	}
	to := size - 1
	if last != "" {
		n, ok := number(last)
		if !ok || n < from {
			return 0, 0, false, errInvalidRange
		}
		to = min(n, to)
	}
	return from, to - from + 1, true, nil
}

func getRange(ctx context.Context, store Bucket, object tenantobjects.Object, offset, length uint64,
	destination string) ([]tenantobjects.NodeFailure, error) {
	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // a path the caller made
	if err != nil {
		return nil, err
	}
	failed, err := store.GetRange(ctx, object, offset, length, file)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return failed, err
}
