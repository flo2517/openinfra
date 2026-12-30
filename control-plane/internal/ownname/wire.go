package ownname

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Wire-level DNS, the part of the resolver client that reads record types the
// standard library hides (ADR-082 Amendment 1: a CNAME at the record name or at
// the full name). Only what the gateway needs: one question, the answers, and
// the flags. It is not a general DNS library.

const (
	typeA     uint16 = 1
	typeCNAME uint16 = 5
	typeTXT   uint16 = 16
	classIN   uint16 = 1

	flagAD uint16 = 0x0020
	flagQR uint16 = 0x8000
)

var errShort = errors.New("ownname: short DNS message")

// buildQuery encodes one question with recursion desired.
func buildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	msg := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0120) // RD and AD: a validating resolver sets AD only when asked (DN48)
	binary.BigEndian.PutUint16(msg[4:], 1)      // one question
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, ErrNonCanonical
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, classIN)
	return msg, nil
}

// answerRR is one resource record of the answer section that the gateway reads.
type answerRR struct {
	typ    uint16
	pieces []string // TXT only: the strings of one record
}

// response is what the gateway reads from one answer.
type response struct {
	rcode   int
	ad      bool
	answers []answerRR
}

// skipName returns the offset after a name (labels or a compression pointer).
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errShort
		}
		b := msg[off]
		switch {
		case b == 0:
			return off + 1, nil
		case b&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, errShort
			}
			return off + 2, nil
		case b&0xC0 != 0:
			return 0, errors.New("ownname: unsupported label type")
		default:
			off += 1 + int(b)
		}
	}
}

// parseResponse reads a response to a question with the given id and type.
func parseResponse(msg []byte, id uint16) (response, error) {
	var r response
	if len(msg) < 12 {
		return r, errShort
	}
	if binary.BigEndian.Uint16(msg[0:]) != id {
		return r, errors.New("ownname: response id does not match the question")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&flagQR == 0 {
		return r, errors.New("ownname: not a response")
	}
	r.rcode = int(flags & 0x0F)
	r.ad = flags&flagAD != 0
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(msg, off); err != nil {
			return r, err
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if off, err = skipName(msg, off); err != nil {
			return r, err
		}
		if off+10 > len(msg) {
			return r, errShort
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return r, errShort
		}
		rr := answerRR{typ: typ}
		if typ == typeTXT {
			for p := off; p < off+rdlen; {
				l := int(msg[p])
				if p+1+l > off+rdlen {
					return r, errShort
				}
				rr.pieces = append(rr.pieces, string(msg[p+1:p+1+l]))
				p += 1 + l
			}
		}
		r.answers = append(r.answers, rr)
		off += rdlen
	}
	return r, nil
}

// flagTC is the truncation bit: a truncated answer is not an answer to the question.
const flagTC uint16 = 0x0200

// decodeName reads a name at off and returns it lowercase, without the trailing dot, and the
// offset after it in the message. Compression pointers are followed a bounded number of times.
func decodeName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	for hops := 0; ; hops++ {
		if hops > 16 || off >= len(msg) {
			return "", 0, errShort
		}
		b := msg[off]
		switch {
		case b == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		case b&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return "", 0, errShort
			}
			if next < 0 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		case b&0xC0 != 0:
			return "", 0, errors.New("ownname: unsupported label type")
		default:
			if off+1+int(b) > len(msg) {
				return "", 0, errShort
			}
			labels = append(labels, string(msg[off+1:off+1+int(b)]))
			off += 1 + int(b)
		}
	}
}

// parseAnswer reads the answer to one question: the id must match, the message must be a
// response that is not truncated, its question must be the one asked (name and type, class IN),
// and each answer of the asked type must be owned by the asked name. Anything else is silence.
func parseAnswer(msg []byte, id uint16, qname string, qtype uint16) (response, error) {
	if len(msg) < 12 {
		return response{}, errShort
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&flagTC != 0 {
		return response{}, errors.New("ownname: truncated answer")
	}
	if binary.BigEndian.Uint16(msg[4:]) != 1 {
		return response{}, errors.New("ownname: the answer does not carry one question")
	}
	off := 12
	name, off, err := decodeName(msg, off)
	if err != nil {
		return response{}, err
	}
	if off+4 > len(msg) {
		return response{}, errShort
	}
	if name != strings.ToLower(qname) || binary.BigEndian.Uint16(msg[off:]) != qtype || binary.BigEndian.Uint16(msg[off+2:]) != classIN {
		return response{}, errors.New("ownname: the answer's question is not the one asked")
	}
	off += 4
	r, err := parseResponse(msg, id)
	if err != nil {
		return response{}, err
	}
	// Owners are checked on a second pass, over the same records, so parseResponse stays the
	// one place that reads the wire.
	an := int(binary.BigEndian.Uint16(msg[6:]))
	for i := 0; i < an; i++ {
		owner, next, err := decodeName(msg, off)
		if err != nil {
			return response{}, err
		}
		if next+10 > len(msg) {
			return response{}, errShort
		}
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		typ := binary.BigEndian.Uint16(msg[next:])
		if owner != strings.ToLower(qname) && typ == qtype {
			return response{}, errors.New("ownname: an answer is owned by another name")
		}
		off = next + 10 + rdlen
	}
	return r, nil
}
