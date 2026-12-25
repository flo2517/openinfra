package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/openinfra/network/internal/networkvalidator"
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

// logsMailboxCheck refuses a mailbox list that the grant after placement could not use, before anything is paid.
// Plain http is accepted only with the development switch.
func logsMailboxCheck(mailboxes string, allowHTTP bool) error {
	if strings.TrimSpace(mailboxes) == "" {
		return errors.New("--logs needs --mailboxes: the log grant is put there after placement")
	}
	for index, item := range strings.Split(mailboxes, ",") {
		item = strings.TrimSpace(item)
		if strings.HasPrefix(item, "http://") && !allowHTTP {
			return fmt.Errorf("--mailboxes entry %d: a mailbox is https://; --allow-http-mailboxes is for development only (refused before paying)", index+1)
		}
		if _, err := networkvalidator.ParseMailbox(item, allowHTTP); err != nil {
			return fmt.Errorf("--mailboxes entry %d: %w (refused before paying)", index+1, err)
		}
	}
	return nil
}
