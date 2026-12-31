package nova

import (
	"encoding/json"
	"testing"
)

func TestNetworkingFieldsAServerCreateDoesNotActOnAreRefused(t *testing.T) {
	for body, want := range map[string]string{
		`{}`:                   "",
		`{"networks": null}`:   "",
		`{"networks": "auto"}`: "",
		`{"networks": [ ], "security_groups":[]}`: "",
		`{"networks": "none"}`:                    "networks",
		`{"networks": [{"port": "p"}]}`:           "networks",
		`{"security_groups": [{"name": "web"}]}`:  "security_groups",
	} {
		var request createServerRequest
		if err := json.Unmarshal([]byte(`{"server":`+body+`}`), &request); err != nil {
			t.Fatal(err)
		}
		if got := request.unsupportedNetworking(); got != want {
			t.Fatalf("%s: got %q, want %q", body, got, want)
		}
	}
}
