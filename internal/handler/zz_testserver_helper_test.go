package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// newTestServer skips a test when the environment cannot open loopback
// sockets; otherwise httptest panics and hides the rest of the package.
func newTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Skipf("test environment cannot open sockets: %v", r)
			}
		}()
		srv = httptest.NewServer(h)
	}()
	t.Cleanup(srv.Close)
	return srv
}
