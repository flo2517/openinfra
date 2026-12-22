package tenantclient

import (
	"math/big"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// ss58Base58Alphabet is Bitcoin's base58 alphabet, as SS58 uses it.
const ss58Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// ss58GenericPrefix is the generic Substrate network prefix (42), the one the dev
// chain reports. A node takes an account in system_accountNextIndex in this form
// and refuses a hex account ("Base 58 requirement is violated").
const ss58GenericPrefix = 42

// SS58Address encodes a 32-byte account as an SS58 address with the generic
// Substrate prefix: the prefix byte, the key, then the first two bytes of
// blake2b-512("SS58PRE" || prefix || key), all in base58.
func SS58Address(account [32]byte) string {
	payload := append([]byte{ss58GenericPrefix}, account[:]...)
	digest := blake2b.Sum512(append([]byte("SS58PRE"), payload...))
	payload = append(payload, digest[:2]...)
	return ss58Base58Encode(payload)
}

func ss58Base58Encode(input []byte) string {
	zeros := 0
	for zeros < len(input) && input[zeros] == 0 {
		zeros++
	}
	value := new(big.Int).SetBytes(input)
	base := big.NewInt(58)
	mod := new(big.Int)
	var digits []byte
	for value.Sign() > 0 {
		value.DivMod(value, base, mod)
		digits = append(digits, ss58Base58Alphabet[mod.Int64()])
	}
	var out strings.Builder
	for i := 0; i < zeros; i++ {
		out.WriteByte(ss58Base58Alphabet[0])
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(digits[i])
	}
	return out.String()
}
