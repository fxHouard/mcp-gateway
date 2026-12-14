package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Without approvals.page, the page's paths answer 404 with what sets it
// up, not Go's bare "404 page not found".
func TestNoApprovalPage(t *testing.T) {
	for _, path := range []string{"/approvals/", "/approvals/a-123", "/console/"} {
		w := httptest.NewRecorder()
		noApprovalPage(w, httptest.NewRequest(http.MethodGet, path, nil))
		body := w.Body.String()
		if w.Code != http.StatusNotFound || !strings.Contains(body, "no approval page") ||
			!strings.Contains(body, "setup http -client-id") ||
			w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Errorf("%s: %d %q %v", path, w.Code, body, w.Header())
		}
	}
}
