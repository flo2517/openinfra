package main

import "testing"

func TestParseUpgradeCommand(t *testing.T) {
	for _, test := range []struct {
		args []string
		want upgradeCommand
	}{
		{[]string{"propose-upgrade", "r.wasm"}, upgradeCommand{name: "propose-upgrade", codeFile: "r.wasm"}},
		{[]string{"approve-upgrade", "4", "r.wasm"}, upgradeCommand{name: "approve-upgrade", proposal: 4, codeFile: "r.wasm"}},
		{[]string{"reject-proposal", "4", "--finality-stalled"}, upgradeCommand{name: "reject-proposal", proposal: 4, finalityStalled: true}},
		{[]string{"execute-upgrade", "--finality-stalled", "4", "r.wasm"}, upgradeCommand{name: "execute-upgrade", proposal: 4, codeFile: "r.wasm", finalityStalled: true}},
		{[]string{"apply-upgrade", "r.wasm"}, upgradeCommand{name: "apply-upgrade", codeFile: "r.wasm"}},
	} {
		got, err := parseUpgradeCommand(test.args)
		if err != nil || got != test.want {
			t.Errorf("%v: %+v, %v", test.args, got, err)
		}
	}
	for _, args := range [][]string{
		{"propose-upgrade"},
		{"approve-upgrade", "4"}, // an approval needs the code the validator built
		{"approve-upgrade", "r.wasm", "4"},
		{"reject-proposal", "4", "r.wasm"},
		{"apply-upgrade", "r.wasm", "--force"},
	} {
		if _, err := parseUpgradeCommand(args); err == nil {
			t.Errorf("%v: want an error", args)
		}
	}
}
