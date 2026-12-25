package main

import "testing"

// The own-domain intake serves its names only through the SNI listener, so the command
// builds one with the own-domain switch on.
func TestOwnDomainCommandBuildsTheSNIListener(t *testing.T) {
	f := newOwnFixture(t)
	if f.app.sni == nil {
		t.Fatal("the own-domain command has no SNI listener: own names would have no way to be served")
	}
}
