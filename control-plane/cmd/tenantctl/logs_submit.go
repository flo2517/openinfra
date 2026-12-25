package main

import (
	"errors"
)

// logsSwitchVar turns the tenant's logs on for submit. It stays off until the log reader's checks are
// merged: the setting is read here, so `submit --logs` is refused by default and before any payment.
const logsSwitchVar = "OPENINFRA_TENANT_LOGS_ENABLED"

// logsRefusal refuses `submit --logs` while the switch is not set to true. It changes nothing: the refusal
// comes before the scheduling, so no lease is paid for.
func logsRefusal(logs bool, switchValue string) error {
	if !logs {
		return nil
	}
	if switchValue == "true" {
		return nil
	}
	return errors.New("--logs is refused: the tenant's logs are switched off until the log reader's checks are merged (set " + logsSwitchVar + "=true only for a test stack)")
}
