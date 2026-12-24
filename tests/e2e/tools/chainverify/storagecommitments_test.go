package main

import (
	"encoding/binary"
	"testing"
)

func TestCountDayReadsEachPart(t *testing.T) {
	record := make([]byte, dayRecordBytes)
	record[0], record[36], record[37], record[108] = 0b101, 1, 1, 0b11
	got, err := countDay(7, record)
	if err != nil || got != (dayCounts{day: 7, passed: 2, failed: 2, challenged: 2}) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := countDay(7, record[:119]); err == nil {
		t.Fatal("a short record decoded")
	}
}

func TestCommitmentHeldTakesOnlyItsReason(t *testing.T) {
	entry := func(pallet, reason byte, amount uint64) []byte {
		return binary.LittleEndian.AppendUint64([]byte{pallet, reason}, amount)
	}
	value := append([]byte{3 << 2}, entry(23, 1, 16)...)
	value = append(value, entry(23, 0, 100)...)
	value = append(value, entry(11, 1, 100)...)
	if held, err := commitmentHeld(value); err != nil || held != 16 {
		t.Fatalf("%d %v", held, err)
	}
	if held, err := commitmentHeld(nil); err != nil || held != 0 {
		t.Fatalf("%d %v", held, err)
	}
}
