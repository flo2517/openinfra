package mailbox

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The endpoint-record route is off unless EnableEndpointRecords is called: the
// path answers 404 and nothing is stored.
func TestTheEndpointRecordRouteIsOffByDefault(t *testing.T) {
	server := NewServer(NewStore(8), nil, nil)
	handler := server.Handler()
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		request := httptest.NewRequest(method, "/endpoint-records/00", nil)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s with the route off: want 404, got %d", method, recorder.Code)
		}
	}
}
