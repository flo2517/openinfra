package blockchainbridge

import (
	"math/big"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// ss58Alphabet is Bitcoin's base58 alphabet, as SS58 uses it.
const ss58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// ss58Prefix is the generic Substrate network prefix (42), the one the dev
// chain reports. Nodes reject a hex account in system_accountNextIndex and
// accept only the SS58 form ("Base 58 requirement is violated").
const ss58Prefix = 42

// SS58Account encodes a 32-byte account as an SS58 address with the generic
// Substrate prefix: prefix byte, the key, then the first two bytes of
// blake2b-512("SS58PRE" || prefix || key), all base58.
func SS58Account(account [32]byte) string {
	payload := append([]byte{ss58Prefix}, account[:]...)
	digest := blake2b.Sum512(append([]byte("SS58PRE"), payload...))
	payload = append(payload, digest[:2]...)
	return base58Encode(payload)
}

func base58Encode(input []byte) string {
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
		digits = append(digits, ss58Alphabet[mod.Int64()])
	}
	var out strings.Builder
	for i := 0; i < zeros; i++ {
		out.WriteByte(ss58Alphabet[0])
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(digits[i])
	}
	return out.String()
}
