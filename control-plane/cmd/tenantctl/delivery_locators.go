package main

import (
	"fmt"
	"net/url"
)

// checkDeliveryLocators refuses a delivery address the provider could never fetch: it must be an absolute
// http or https URL with a host. Checked before a submit pays.
func checkDeliveryLocators(locators []string) error {
	for index, locator := range locators {
		parsed, err := url.Parse(locator)
		if err != nil {
			return fmt.Errorf("--mailboxes entry %d is not a URL (refused before paying): %w", index+1, err)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("--mailboxes entry %d must start with http:// or https:// (refused before paying)", index+1)
		}
		if parsed.Host == "" {
			return fmt.Errorf("--mailboxes entry %d has no host (refused before paying)", index+1)
		}
	}
	return nil
}
