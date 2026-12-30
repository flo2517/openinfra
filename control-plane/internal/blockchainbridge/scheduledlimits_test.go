package blockchainbridge

import (
	"encoding/binary"
	"testing"
)

// Memory and storage are different magnitudes on purpose, so a swap of the two fields fails the test.
func TestDecodeScheduledLimitsReadsEachFieldAtItsOffset(t *testing.T) {
	record := make([]byte, scheduledLeaseRecordLen)
	binary.LittleEndian.PutUint32(record[64:68], 501)
	binary.LittleEndian.PutUint64(record[68:76], 129)
	binary.LittleEndian.PutUint64(record[76:84], 7)
	got, err := decodeScheduledLimits(record)
	if err != nil {
		t.Fatal(err)
	}
	if got.CPUMillicores != 501 || got.RAMMB != 129 || got.StorageGB != 7 {
		t.Fatalf("decoded %+v, want cpu 501, ram 129, storage 7", got)
	}
}

func TestDecodeScheduledLimitsRefusesWrongLength(t *testing.T) {
	if _, err := decodeScheduledLimits(make([]byte, scheduledLeaseRecordLen-1)); err == nil {
		t.Fatal("a short record must be refused")
	}
}
