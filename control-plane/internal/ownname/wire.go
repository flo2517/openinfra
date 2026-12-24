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
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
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
