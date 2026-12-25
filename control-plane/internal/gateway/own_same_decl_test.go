package gateway

import "testing"

// A renewal keeps the hash of its record and moves the expiry: the two are not the same
// declaration, so an end for the old one must not delete the renewed one.
func TestARenewalWithTheSameRecordIsNotTheSameDeclaration(t *testing.T) {
	old := ownDecl{H: "ab", Expiry: 100}
	renewed := ownDecl{H: "ab", Expiry: 200}
	if sameOwnDecl(old, renewed) {
		t.Fatal("a renewal with the same record hash was taken for the old declaration")
	}
	if !sameOwnDecl(old, ownDecl{H: "ab", Expiry: 100}) {
		t.Fatal("the same declaration was not recognised")
	}
}
