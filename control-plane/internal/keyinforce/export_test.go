package keyinforce

import "time"

// SetRefreshReadTimeoutForTest shortens the refresh read timeout. Tests only.
func SetRefreshReadTimeoutForTest(d time.Duration) { refreshReadTimeout = d }
