package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func probeRequest(body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/aleef/velocity-probes", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return rr
}

// The route refuses before touching the store in every case below; the store is nil here on purpose.
func TestVelocityProbeRefusalsBeforeAnyStoreAccess(t *testing.T) {
	cases := []struct {
		name  string
		aleef bool
		body  string
		want  int
	}{
		{"add-on not configured", false, `{"engagement_id":"eng-1","base_url":"https://uat.bank.example:8443"}`, http.StatusServiceUnavailable},
		{"engagement id missing", true, `{"base_url":"https://uat.bank.example:8443"}`, http.StatusBadRequest},
		{"engagement id malformed", true, `{"engagement_id":"../etc","base_url":"https://uat.bank.example:8443"}`, http.StatusBadRequest},
		{"base url has credentials", true, `{"engagement_id":"eng-1","base_url":"https://user:pw@uat.bank.example"}`, http.StatusBadRequest},
		{"base url not http(s)", true, `{"engagement_id":"eng-1","base_url":"ftp://uat.bank.example"}`, http.StatusBadRequest},
		{"path without leading slash", true, `{"engagement_id":"eng-1","base_url":"https://uat.bank.example:8443","path":"v2/payments"}`, http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := &Handler{}
			if c.aleef {
				h.aleef = &aleefState{}
			}
			rr := probeRequest(c.body)
			h.StartAleefVelocityProbe(rr, httptest.NewRequest(http.MethodPost, "/api/aleef/velocity-probes", strings.NewReader(c.body)))
			if rr.Code != c.want {
				t.Fatalf("status = %d, want %d (body %s)", rr.Code, c.want, rr.Body.String())
			}
		})
	}
}
