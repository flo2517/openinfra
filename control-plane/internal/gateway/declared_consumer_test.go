package gateway

import "testing"

// Taking a consumer out ends its open entries and keeps every other consumer's. The revision of a
// closed entry stays, so an older opening cannot reopen it.
func TestTakingAConsumerOutClosesItsOpenEntriesOnly(t *testing.T) {
	d := NewDeclared()
	a, b := [32]byte{1}, [32]byte{2}
	d.routes[10] = declaredRoute{revision: 4, open: true, consumer: a, port: 443}
	d.routes[11] = declaredRoute{revision: 7, open: true, consumer: a, port: 443}
	d.routes[12] = declaredRoute{revision: 3, open: true, consumer: b, port: 443}
	d.routes[13] = declaredRoute{revision: 9}
	if n := d.CloseConsumer(a); n != 2 {
		t.Fatalf("closed %d entries, want the two of the consumer taken out", n)
	}
	for _, lease := range []uint64{10, 11} {
		r := d.routes[lease]
		if r.open || r.consumer != ([32]byte{}) {
			t.Fatalf("lease %d of the consumer taken out is still open", lease)
		}
	}
	if r := d.routes[11]; r.revision != 7 {
		t.Fatalf("the revision of a closed entry changed: %d", r.revision)
	}
	if !d.routes[12].open {
		t.Fatal("another consumer's open entry was closed")
	}
	if n := d.CloseConsumer(a); n != 0 {
		t.Fatalf("a second close closed %d entries", n)
	}
}
