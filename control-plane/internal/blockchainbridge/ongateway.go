package blockchainbridge

import (
	"errors"
	"fmt"
)

// pallet-gateway (ADR-069 G1, issue #54) is runtime pallet index 26. The
// call indexes match blockchain/pallets/gateway/src/lib.rs.
const (
	gatewayPalletIndex          byte = 26
	gatewayRegisterCallIndex    byte = 0
	gatewayDeregisterCallIndex  byte = 1
	gatewaySetBondAmountCallIdx byte = 2
	maxGatewayEndpointBytes          = 128 // runtime MaxGatewayEndpointLen
)

// ErrGatewayEndpointTooLong is returned before encoding a register call whose
// endpoint exceeds the runtime bound.
var ErrGatewayEndpointTooLong = errors.New("gateway endpoint exceeds the runtime bound")

// ErrGatewayEndpointEmpty is returned before encoding a register call with no
// endpoint, which the runtime refuses.
var ErrGatewayEndpointEmpty = errors.New("gateway endpoint is empty")

// EncodeGatewayRegisterCall encodes gateway.register(endpoint, transport_key).
// The endpoint is a SCALE Vec<u8>: a compact length, then the bytes.
func EncodeGatewayRegisterCall(endpoint []byte, transportKey [32]byte) ([]byte, error) {
	if len(endpoint) == 0 {
		return nil, ErrGatewayEndpointEmpty
	}
	if len(endpoint) > maxGatewayEndpointBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrGatewayEndpointTooLong, len(endpoint))
	}
	call := []byte{gatewayPalletIndex, gatewayRegisterCallIndex}
	call = append(call, CompactUint(uint64(len(endpoint)))...)
	call = append(call, endpoint...)
	return append(call, transportKey[:]...), nil
}

// EncodeGatewayDeregisterCall encodes gateway.deregister().
func EncodeGatewayDeregisterCall() []byte {
	return []byte{gatewayPalletIndex, gatewayDeregisterCallIndex}
}

// EncodeGatewaySetBondAmountCall encodes gateway.set_bond_amount(amount). The
// runtime's Balance is u64, so the amount is 8 bytes little-endian. This call is
// governance-only: a passed proposal dispatches it.
func EncodeGatewaySetBondAmountCall(amount uint64) []byte {
	call := []byte{gatewayPalletIndex, gatewaySetBondAmountCallIdx}
	for i := 0; i < 8; i++ {
		call = append(call, byte(amount>>(8*i)))
	}
	return call
}
