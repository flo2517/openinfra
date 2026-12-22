package s3gateway

// The aws-chunked body with a trailing checksum, which AWS clients send by
// default: chunks of "<size in hex>\r\n<data>\r\n", a chunk of size zero, the
// checksum as a trailer line, and an empty line. The unsigned form only:
// x-amz-content-sha256 is streamingUnsigned.

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const streamingUnsigned = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"

var errBadFraming = errors.New("s3gateway: the chunked body is malformed")

// maxLine bounds a chunk size line or a trailer line.
const maxLine = 4 << 10

type chunkedBody struct {
	source *bufio.Reader
	// left is what remains of the current chunk, read what has been returned
	// and declared the x-amz-decoded-content-length.
	left, read, declared int64
	trailer              string
	sum                  hash.Hash
	end                  error
}

// newChunkedBody decodes body as the headers of its request describe it.
func newChunkedBody(body io.Reader, header http.Header) (io.Reader, *apiError) {
	declared, refused := decodedLength(header)
	if refused != nil {
		return nil, refused
	}
	trailer := strings.ToLower(header.Get("X-Amz-Trailer"))
	algorithm, ok := strings.CutPrefix(trailer, "x-amz-checksum-")
	create, known := checksums[algorithm]
	if !ok || !known {
		return nil, errNotImplemented("this trailer is not supported: " + trailer)
	}
	return &chunkedBody{
		source: bufio.NewReaderSize(body, maxLine), declared: declared, trailer: trailer, sum: create(),
	}, nil
}

func decodedLength(header http.Header) (int64, *apiError) {
	length, err := strconv.ParseInt(header.Get("X-Amz-Decoded-Content-Length"), 10, 64)
	if err != nil || length < 0 {
		return 0, errInvalidRequest("x-amz-decoded-content-length is required with a chunked body")
	}
	return length, nil
}

// line reads one line ending in CRLF, without it. The end of the source is not
// the end of a line: a body cut short is never a complete one.
func (c *chunkedBody) line() (string, error) {
	line, err := c.source.ReadSlice('\n')
	switch {
	case errors.Is(err, io.EOF):
		return "", io.ErrUnexpectedEOF
	case errors.Is(err, bufio.ErrBufferFull):
		return "", errBadFraming
	case err != nil:
		return "", err
	}
	text, ok := strings.CutSuffix(string(line), "\r\n")
	if !ok {
		return "", errBadFraming
	}
	return text, nil
}

// next reads the size of the next chunk; a zero size ends the body, after its
// trailer has been checked.
func (c *chunkedBody) next() error {
	text, err := c.line()
	if err != nil {
		return err
	}
	size, err := strconv.ParseUint(text, 16, 63)
	if err != nil || int64(size) > c.declared-c.read { //nolint:gosec // parsed on 63 bits
		return errBadFraming
	}
	c.left = int64(size) //nolint:gosec // parsed on 63 bits
	if c.left > 0 {
		return nil
	}
	trailer, err := c.line()
	if err != nil {
		return err
	}
	name, value, _ := strings.Cut(trailer, ":")
	want, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if strings.ToLower(name) != c.trailer || decodeErr != nil {
		return errBadFraming
	}
	if empty, err := c.line(); err != nil || empty != "" {
		return errors.Join(errBadFraming, err)
	}
	if _, err := c.source.ReadByte(); err != io.EOF {
		return errBadFraming
	}
	if c.read != c.declared || string(c.sum.Sum(nil)) != string(want) {
		return errBadDigest
	}
	return io.EOF
}

func (c *chunkedBody) Read(p []byte) (int, error) {
	if c.end != nil {
		return 0, c.end
	}
	if c.left == 0 {
		if err := c.next(); err != nil {
			c.end = err
			return 0, err
		}
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.source.Read(p)
	_, _ = c.sum.Write(p[:n])
	c.left -= int64(n)
	c.read += int64(n)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	if err == nil && c.left == 0 {
		var after string
		after, err = c.line()
		if err == nil && after != "" {
			err = fmt.Errorf("%w: a chunk is longer than its size", errBadFraming)
		}
	}
	if err != nil {
		c.end = err
	}
	return n, err
}
