package gateway

import "testing"

// With several consumers: the caller serves exactly the set it is given. A consumer outside the
// set, and the zero account, are never served; replacing the set takes a consumer out at once.
func TestTheServedSetIsExactlyTheConsumersGiven(t *testing.T) {
	c := &IngressCaller{}
	a, b, other := [32]byte{1}, [32]byte{2}, [32]byte{3}
	if c.serves(a) {
		t.Fatal("an empty set serves a consumer")
	}
	c.SetServedConsumers([][32]byte{a, b, {}})
	if !c.serves(a) || !c.serves(b) {
		t.Fatal("a consumer in the set is not served")
	}
	if c.serves(other) || c.serves([32]byte{}) {
		t.Fatal("a consumer outside the set, or the zero account, is served")
	}
	c.SetServedConsumers([][32]byte{b})
	if c.serves(a) || !c.serves(b) {
		t.Fatal("replacing the set did not take the removed consumer out")
	}
	c.SetServedConsumer(other)
	if c.serves(b) || !c.serves(other) {
		t.Fatal("the single-consumer setter does not replace the set")
	}
}
