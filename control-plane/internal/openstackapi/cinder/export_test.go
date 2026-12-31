package cinder

import (
	"testing"
	"time"
)

// SetDeleteFinishTimeout shortens the time to finish a delete for one test.
func SetDeleteFinishTimeout(t *testing.T, limit time.Duration) {
	before := deleteFinishTimeout
	deleteFinishTimeout = limit
	t.Cleanup(func() { deleteFinishTimeout = before })
}
