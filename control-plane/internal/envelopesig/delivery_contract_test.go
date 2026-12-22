package envelopesig

// The mailbox header is the contract between the Go and Python delivery code: Python's put_envelope
// (sdk/python/tenant_sdk/delivery.py) sends the consumer's signature in this header, as hex.
// sdk/python/tests/test_delivery.py pins the same literal on its side.

import "testing"

func TestSignatureHeaderIsTheNameThePythonSDKSends(t *testing.T) {
	if SignatureHeader != "X-OpenInfra-Consumer-Signature" {
		t.Fatalf("SignatureHeader = %q; the Python SDK sends X-OpenInfra-Consumer-Signature", SignatureHeader)
	}
}
