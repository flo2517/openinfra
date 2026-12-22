package s3gateway

// AWS Signature Version 4, header form, as S3 uses it. Presigned URLs and
// signed chunked bodies are not accepted.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	algorithm  = "AWS4-HMAC-SHA256"
	amzTime    = "20060102T150405Z"
	maxSkew    = 15 * time.Minute
	terminator = "aws4_request"
)

// Credentials are the access key a tenant's S3 client signs with. They guard
// the loopback gateway only; no node and no other service knows them.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
}

func mac(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

// encode is SigV4's URI encoding: everything but unreserved characters, and
// the slashes of a path.
func encode(value string, keepSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9',
			c == '-', c == '.', c == '_', c == '~', c == '/' && keepSlash:
			out.WriteByte(c)
		default:
			out.WriteByte('%')
			out.WriteByte(hexDigits[c>>4])
			out.WriteByte(hexDigits[c&15])
		}
	}
	return out.String()
}

func canonicalQuery(raw string) (string, bool) {
	var pairs [][2]string
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, "=")
		name, nameErr := url.QueryUnescape(name)
		value, valueErr := url.QueryUnescape(value)
		if nameErr != nil || valueErr != nil {
			return "", false
		}
		pairs = append(pairs, [2]string{encode(name, false), encode(value, false)})
	}
	slices.SortFunc(pairs, func(a, b [2]string) int {
		if c := strings.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return strings.Compare(a[1], b[1])
	})
	joined := make([]string, len(pairs))
	for i, pair := range pairs {
		joined[i] = pair[0] + "=" + pair[1]
	}
	return strings.Join(joined, "&"), true
}

// headerValue is a header as it was signed. The server moves Host and
// Content-Length out of the header map.
func headerValue(r *http.Request, name string) (string, bool) {
	switch name {
	case "host":
		return r.Host, true
	case "content-length":
		return strconv.FormatInt(r.ContentLength, 10), r.ContentLength >= 0
	}
	values := r.Header.Values(name)
	if len(values) == 0 {
		return "", false
	}
	trimmed := make([]string, len(values))
	for i, value := range values {
		trimmed[i] = strings.Join(strings.Fields(value), " ")
	}
	return strings.Join(trimmed, ","), true
}

// authenticate checks the request's signature and returns the payload hash
// the client signed.
func (c Credentials) authenticate(r *http.Request, now time.Time) (string, *apiError) {
	rest, ok := strings.CutPrefix(r.Header.Get("Authorization"), algorithm+" ")
	if !ok {
		return "", errAccessDenied("a Signature Version 4 Authorization header is required")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[name] = value
	}
	// <access key>/<date>/<region>/s3/aws4_request
	scope := strings.Split(fields["Credential"], "/")
	if len(scope) != 5 || scope[3] != "s3" || scope[4] != terminator {
		return "", errAccessDenied("malformed credential scope")
	}
	if scope[0] != c.AccessKeyID {
		return "", &apiError{http.StatusForbidden, "InvalidAccessKeyId", "unknown access key"}
	}
	date := r.Header.Get("X-Amz-Date")
	signedAt, err := time.Parse(amzTime, date)
	if err != nil || !strings.HasPrefix(date, scope[1]) {
		return "", errAccessDenied("x-amz-date is missing or does not match the credential scope")
	}
	if skew := now.Sub(signedAt); skew > maxSkew || skew < -maxSkew {
		return "", &apiError{http.StatusForbidden, "RequestTimeTooSkewed", "the request is too old or too new"}
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	if payload == "" {
		return "", errInvalidRequest("x-amz-content-sha256 is required")
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	if !slices.Contains(signed, "host") {
		return "", errAccessDenied("the host header must be signed")
	}
	// An unsigned x-amz- header could be added to a captured request.
	for name := range r.Header {
		if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-amz-") && !slices.Contains(signed, lower) {
			return "", errAccessDenied("the header " + lower + " is not signed")
		}
	}
	var headers strings.Builder
	for _, name := range signed {
		value, present := headerValue(r, name)
		if !present {
			return "", errAccessDenied("a signed header is missing: " + name)
		}
		headers.WriteString(name + ":" + value + "\n")
	}
	query, ok := canonicalQuery(r.URL.RawQuery)
	if !ok {
		return "", errInvalidRequest("malformed query string")
	}
	canonical := strings.Join([]string{
		r.Method, encode(r.URL.Path, true), query, headers.String(), fields["SignedHeaders"], payload,
	}, "\n")
	digest := sha256.Sum256([]byte(canonical))
	toSign := strings.Join([]string{
		algorithm, date, strings.Join(scope[1:], "/"), hex.EncodeToString(digest[:]),
	}, "\n")
	key := []byte("AWS4" + c.SecretAccessKey)
	for _, part := range scope[1:] {
		key = mac(key, part)
	}
	given, err := hex.DecodeString(fields["Signature"])
	if err != nil || !hmac.Equal(given, mac(key, toSign)) {
		return "", &apiError{http.StatusForbidden, "SignatureDoesNotMatch", "the signature does not match"}
	}
	return payload, nil
}
