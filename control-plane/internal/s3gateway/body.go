package s3gateway

// Integrity of an uploaded body. The checks run as the body is read, and a
// mismatch is returned in place of io.EOF, so that the object is refused before
// anything is sent to a node and no plaintext is written to disk.

import (
	"crypto/md5"  //nolint:gosec // Content-MD5, a transfer checksum a client asked for, not a security boundary
	"crypto/sha1" //nolint:gosec // a transfer checksum a client asked for, not a security boundary
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"net/http"
	"strings"
)

var errBadDigest = errors.New("s3gateway: the body does not match its digest")

// crc64NVME is the reflected polynomial of the CRC-64/NVME checksum.
const crc64NVME = 0x9a6c9329ac4bc9b5

var checksums = map[string]func() hash.Hash{
	"crc32":     func() hash.Hash { return crc32.NewIEEE() },
	"crc32c":    func() hash.Hash { return crc32.New(crc32.MakeTable(crc32.Castagnoli)) },
	"crc64nvme": func() hash.Hash { return crc64.New(crc64.MakeTable(crc64NVME)) },
	"sha1":      sha1.New,
	"sha256":    sha256.New,
}

type check struct {
	hash hash.Hash
	want []byte
}

type verifiedBody struct {
	source io.Reader
	checks []check
}

func (b *verifiedBody) Read(p []byte) (int, error) {
	n, err := b.source.Read(p)
	for _, c := range b.checks {
		_, _ = c.hash.Write(p[:n])
	}
	if err == io.EOF {
		for _, c := range b.checks {
			if string(c.hash.Sum(nil)) != string(c.want) {
				return n, errBadDigest
			}
		}
	}
	return n, err
}

// verify wraps body with every digest the request states: the signed payload
// hash, Content-MD5 and any x-amz-checksum- header.
func verify(body io.Reader, payload string, header http.Header) (io.Reader, *apiError) {
	verified := &verifiedBody{source: body}
	switch {
	case payload == "UNSIGNED-PAYLOAD":
	case payload == streamingUnsigned:
		decoded, refused := newChunkedBody(body, header)
		if refused != nil {
			return nil, refused
		}
		verified.source = decoded
	case strings.HasPrefix(payload, "STREAMING-"):
		return nil, errNotImplemented("signed chunked uploads are not supported: " + payload)
	default:
		want, err := hex.DecodeString(payload)
		if err != nil || len(want) != sha256.Size {
			return nil, errInvalidRequest("x-amz-content-sha256 is not a SHA-256")
		}
		verified.checks = append(verified.checks, check{sha256.New(), want})
	}
	if stated := header.Get("Content-Md5"); stated != "" {
		want, err := base64.StdEncoding.DecodeString(stated)
		if err != nil || len(want) != md5.Size {
			return nil, errInvalidRequest("malformed content-md5")
		}
		verified.checks = append(verified.checks, check{md5.New(), want})
	}
	if stated := header.Get("Content-Md5"); stated != "" {
		want, err := base64.StdEncoding.DecodeString(stated)
		if err != nil || len(want) != md5.Size {
			return nil, errInvalidRequest("malformed content-md5")
		}
		verified.checks = append(verified.checks, check{md5.New(), want})
	}
	for name := range header {
		algorithm, ok := strings.CutPrefix(strings.ToLower(name), "x-amz-checksum-")
		// These three say how a checksum is made; they are not one.
		if !ok || algorithm == "algorithm" || algorithm == "mode" || algorithm == "type" {
			continue
		}
		create, known := checksums[algorithm]
		if !known {
			return nil, errNotImplemented("this checksum algorithm is not supported: " + algorithm)
		}
		sum := create()
		want, err := base64.StdEncoding.DecodeString(header.Get(name))
		if err != nil || len(want) != sum.Size() {
			return nil, errInvalidRequest("malformed " + strings.ToLower(name))
		}
		verified.checks = append(verified.checks, check{sum, want})
	}
	return verified, nil
}
