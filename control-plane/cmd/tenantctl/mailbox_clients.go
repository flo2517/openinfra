package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/openinfra/network/internal/networkvalidator"
)

// mailboxClients builds one client per https mailbox, each trusting only its own certificate from --mailbox-ca.
// The same clients are used for every call to that mailbox: the check before payment and the sending after it.
// A plain http mailbox gets no entry, so the caller's default client serves it.
func mailboxClients(list string, caFiles string) (map[string]*http.Client, error) {
	items := splitLocators(list)
	var files []string
	if caFiles != "" {
		files = strings.Split(caFiles, ",")
	}
	clients := map[string]*http.Client{}
	for index, item := range items {
		if !strings.HasPrefix(item, "https://") {
			continue
		}
		mailbox, err := networkvalidator.ParseMailbox(item, false)
		if err != nil {
			return nil, fmt.Errorf("--mailboxes entry %d: %w", index+1, err)
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("--mailbox-ca is required with https:// mailboxes (entry %d)", index+1)
		}
		if len(files) > 1 && len(files) != len(items) {
			return nil, fmt.Errorf("--mailbox-ca names %d files for %d mailboxes", len(files), len(items))
		}
		bundle, err := os.ReadFile(strings.TrimSpace(files[min(index, len(files)-1)]))
		if err != nil {
			return nil, fmt.Errorf("--mailbox-ca: %w", err)
		}
		if err := mailbox.TrustCAs(bundle); err != nil {
			return nil, fmt.Errorf("--mailbox-ca for entry %d: %w", index+1, err)
		}
		clients[item] = mailbox.HTTPClient()
	}
	return clients, nil
}
