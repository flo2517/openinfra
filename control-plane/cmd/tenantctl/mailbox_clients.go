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
		// A scheme is the same in any case, as in the request that follows.
		if len(item) < len("https://") || !strings.EqualFold(item[:len("https://")], "https://") {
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

// oneMailboxClient is the client for the only mailbox of a command. An address that is a list, or that has spaces
// around it, is refused: it would name no client, and be sent to with the machine's own certificates.
func oneMailboxClient(address, caFile string, plain *http.Client) (*http.Client, error) {
	if items := splitLocators(address); len(items) != 1 || items[0] != address {
		return nil, fmt.Errorf("--mailbox takes one address, with no space or comma")
	}
	clients, err := mailboxClients(address, caFile)
	if err != nil {
		return nil, err
	}
	if own, ok := clients[address]; ok {
		return own, nil
	}
	return plain, nil
}
