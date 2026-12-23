package gateway

import (
	"encoding/json"
	"net"
	"os"
	"testing"
)

// The address rule is pinned by one fixture, shared with the Rust reader: both
// must refuse exactly the addresses marked refused.
func TestTheAddressRuleMatchesTheSharedFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/lease-address-rule-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Addr    string `json:"addr"`
		Refused bool   `json:"refused"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		r := LeaseRecord{HostPort: net.JoinHostPort(row.Addr, "8443")}
		refused := CheckLeaseAddress(r, false) != nil
		if refused != row.Refused {
			t.Fatalf("%s: refused = %v, fixture says %v", row.Addr, refused, row.Refused)
		}
	}
}
