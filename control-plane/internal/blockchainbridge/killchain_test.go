package blockchainbridge

import (
	"bytes"
	"testing"
)

func TestEncodeSettleProviderRewardCallLayout(t *testing.T) {
	got := EncodeSettleProviderRewardCall(0x0102030405060708)
	want := []byte{rewardsPalletIndex, settleProviderRewardCallIndex, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("settle_provider_reward encoding = %x, want %x", got, want)
	}
}
