package gateway

import (
	"crypto/ed25519"
	"encoding/binary"
)

// ADR-069 Amendment 3, the signed read of a lease endpoint record (accepted with GT1
// and GT2). A registered gateway signs this message with its transport key (Ed25519)
// and sends it to a mailbox as the X-Openinfra-* headers of
// GET /lease-endpoint-records/{lease_id}. The mailbox builds the same message, so both
// sides share this one definition.
const LeaseGetDomain = "openinfra/lease-endpoint-get/v1\x00"

// LeaseGetMessage is what the gateway signs to read lease's record from the mailbox
// named mailboxID (the public base URL the operator configures). The block is a
// finalized block within the mailbox's window.
func LeaseGetMessage(genesis [32]byte, mailboxID string, lease uint64, account [32]byte, block uint64) []byte {
	msg := []byte(LeaseGetDomain)
	msg = append(msg, genesis[:]...)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(mailboxID)))
	msg = append(msg, mailboxID...)
	msg = binary.LittleEndian.AppendUint64(msg, lease)
	msg = append(msg, account[:]...)
	return binary.LittleEndian.AppendUint64(msg, block)
}

// SignLeaseGet signs the read request with the gateway's transport key.
func SignLeaseGet(transport ed25519.PrivateKey, genesis [32]byte, mailboxID string, lease uint64, account [32]byte, block uint64) []byte {
	return ed25519.Sign(transport, LeaseGetMessage(genesis, mailboxID, lease, account, block))
}
