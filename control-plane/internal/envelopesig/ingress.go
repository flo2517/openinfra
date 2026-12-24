package envelopesig

// IngressDeclaration is the tenant's declaration-route kind (ADR-069 Amendment 5, section 3a):
// a declaration sealed to the lease's Agent and carried on /envelopes/{lease_id}/ingress. It
// has its own domains, so a frame or PUT signed for any other kind never verifies as this one.
var IngressDeclaration = Kind{
	FrameDomain: "openinfra-ingress-declaration-part-sig-v1\x00",
	PutDomain:   "openinfra-ingress-declaration-put-v1\x00",
}
