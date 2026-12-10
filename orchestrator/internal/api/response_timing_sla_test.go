package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/audspect/bas/internal/ws"
)

func i64(v int64) *int64 { return &v }

func TestResponseTimingSLAValidation(t *testing.T) {
	ok := responseTimingSLAReq{DetectionMs: i64(300000), ResponseMs: i64(600000), ContainmentMs: i64(900000)}
	if sla, msg := validateResponseTimingSLA(ok); msg != "" || sla.Detection != 5*time.Minute || sla.Containment != 15*time.Minute {
		t.Fatalf("valid SLA refused: %q %+v", msg, sla)
	}
	cases := map[string]responseTimingSLAReq{
		"missing field": {DetectionMs: i64(1), ResponseMs: i64(1)},
		"zero":          {DetectionMs: i64(0), ResponseMs: i64(1), ContainmentMs: i64(1)},
		"negative":      {DetectionMs: i64(-5), ResponseMs: i64(1), ContainmentMs: i64(1)},
		"over a day":    {DetectionMs: i64(1), ResponseMs: i64(int64(25 * time.Hour / time.Millisecond)), ContainmentMs: i64(1)},
	}
	for name, req := range cases {
		if _, msg := validateResponseTimingSLA(req); msg == "" {
			t.Fatalf("%s: refused without a message", name)
		}
	}
}

func TestResponseTimingSLARejectsBadBodyBeforeStorage(t *testing.T) {
	h := &Handler{}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/fleet/response-timing-sla", strings.NewReader(`{"detectionMs":0,"responseMs":1,"containmentMs":1}`))
	router := chi.NewRouter()
	router.Put("/api/fleet/response-timing-sla", h.SetFleetResponseTimingSLA)
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

// Unset means the defaults; a stored value is used by both the settings read and the timing endpoint.
func TestResponseTimingSLAStoredAndUsed(t *testing.T) {
	sharedDB.RunWithPool(t, func(pool *pgxpool.Pool) {
		h := &Handler{db: pool, hub: ws.NewHub()}
		_, configured := h.effectiveResponseTimingSLA(t.Context())
		if configured {
			t.Fatal("nothing stored, yet configured")
		}
		body := `{"detectionMs":120000,"responseMs":240000,"containmentMs":360000}`
		rr := httptest.NewRecorder()
		h.SetFleetResponseTimingSLA(rr, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body)))
		if rr.Code != http.StatusOK {
			t.Fatalf("set: status %d body %s", rr.Code, rr.Body.String())
		}
		sla, configured := h.effectiveResponseTimingSLA(t.Context())
		if !configured || sla.Detection != 2*time.Minute || sla.Response != 4*time.Minute || sla.Containment != 6*time.Minute {
			t.Fatalf("stored SLA not read back: %+v configured=%v", sla, configured)
		}
		// the timing endpoint reports the configured limits and says so
		trr := httptest.NewRecorder()
		router := chi.NewRouter()
		router.Get("/api/runs/{runId}/response-timing", h.GetRunResponseTiming)
		router.ServeHTTP(trr, httptest.NewRequest(http.MethodGet, "/api/runs/run-sla-1/response-timing", nil))
		var out struct {
			SLA           map[string]int64 `json:"sla"`
			SLAConfigured bool             `json:"slaConfigured"`
		}
		_ = json.Unmarshal(trr.Body.Bytes(), &out)
		if !out.SLAConfigured || out.SLA["detectionMs"] != 120000 {
			t.Fatalf("timing endpoint ignored the stored SLA: %+v", out)
		}
	})
}
