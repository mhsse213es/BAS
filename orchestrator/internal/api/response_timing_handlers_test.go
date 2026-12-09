package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func responseTimingRouter(h *Handler) http.Handler {
	r := chi.NewRouter()
	r.Get("/api/runs/{runId}/response-timing", h.GetRunResponseTiming)
	return r
}

func TestResponseTimingRejectsBadRunIdBeforeAnyQuery(t *testing.T) {
	h := &Handler{} // no database: the id check must refuse first
	rec := httptest.NewRecorder()
	responseTimingRouter(h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/..%2Fetc/response-timing", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// A run with no evidence reports all three stages as NOT_MEASURED with a reason, never zero.
func TestResponseTimingEmptyRunIsNotMeasured(t *testing.T) {
	sharedDB.RunWithPool(t, func(pool *pgxpool.Pool) {
		h := &Handler{db: pool}
		rec := httptest.NewRecorder()
		responseTimingRouter(h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/run-empty-1/response-timing", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Stages []struct {
				Stage, Status, Reason string
			} `json:"stages"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Stages) != 3 {
			t.Fatalf("stages = %d, want 3", len(body.Stages))
		}
		for _, s := range body.Stages {
			if s.Status != "NOT_MEASURED" || s.Reason == "" {
				t.Fatalf("stage %s: %+v", s.Stage, s)
			}
		}
	})
}

// A recorded run_started event is the attack clock; with no response, detection or containment evidence those stages
// are NOT_MEASURED, and the response is not inferred from the start.
func TestResponseTimingWithOnlyRunStartMeasuresNothingElse(t *testing.T) {
	sharedDB.RunWithPool(t, func(pool *pgxpool.Pool) {
		start := time.Now().UTC().Add(-time.Minute)
		if _, err := pool.Exec(t.Context(), `INSERT INTO run_events (run_id, seq, type, ts, payload)
			VALUES ('run-timed-1', 1, 'run_started', $1, '{}')`, start); err != nil {
			t.Fatal(err)
		}
		h := &Handler{db: pool}
		rec := httptest.NewRecorder()
		responseTimingRouter(h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/run-timed-1/response-timing", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Stages []struct {
				Stage, Status string
			} `json:"stages"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		for _, s := range body.Stages {
			if s.Status != "NOT_MEASURED" {
				t.Fatalf("stage %s = %s with only a run start", s.Stage, s.Status)
			}
		}
	})
}
