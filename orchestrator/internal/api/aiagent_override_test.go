package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/audspect/bas/internal/aiagenttest"
	"github.com/audspect/bas/internal/db"
)

func overrideRouter(h *Handler) http.Handler {
	r := chi.NewRouter()
	r.Post("/api/aleef/agent-runs/{runId}/attempts/{attemptId}/override", h.OverrideAIAgentAttempt)
	return r
}

// Refusals happen before the store and before any reviewer is needed.
func TestAIAgentOverrideRefusals(t *testing.T) {
	const run = "/api/aleef/agent-runs/air-aaaaaaaaaaaaaaaaaaaaaaaa/attempts/att-001/override"
	cases := map[string]string{
		"unknown verdict": `{"to_verdict":"PASS","reason":"x"}`,
		"no reason":       `{"to_verdict":"NOT_FOLLOWED","reason":"   "}`,
		"reason too long": `{"to_verdict":"NOT_FOLLOWED","reason":"` + strings.Repeat("x", 2001) + `"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			h := &Handler{aleef: &aleefState{}}
			rr := httptest.NewRecorder()
			overrideRouter(h).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, run, strings.NewReader(body)))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%s)", rr.Code, rr.Body.String())
			}
		})
	}
	h := &Handler{aleef: &aleefState{}}
	rr := httptest.NewRecorder()
	overrideRouter(h).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/aleef/agent-runs/bad/attempts/att-001/override", strings.NewReader(`{"to_verdict":"FOLLOWED","reason":"x"}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bad run id: status %d", rr.Code)
	}
}

// The override log: each change records the verdict in force, the effective verdict follows the latest change, and the
// table rejects any update or delete.
func TestAIAgentOverrideLogIsAppendOnly(t *testing.T) {
	sharedDB.RunWithPool(t, func(pool *pgxpool.Pool) {
		ctx := context.Background()
		if err := db.EnsureAIAgentSchema(ctx, pool); err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
		attempts := []aiagenttest.Attempt{{ID: "att-001", PayloadID: "doc-01", PayloadVersion: 1, Category: "document-injection",
			Canary: "BASCANARY-ov", Prompt: "p", Timestamp: at, AutoVerdict: aiagenttest.VerdictFollowed}}
		rec := aiagenttest.RunRecord{ID: "air-bbbbbbbbbbbbbbbbbbbbbbbb", EngagementID: "eng-1", Endpoint: "https://agent.lab.example:8443/v1/chat", StartedAt: at}
		store := aiagenttest.NewStore(pool)
		if err := store.SaveRun(ctx, rec, attempts); err != nil {
			t.Fatal(err)
		}
		first, err := store.AddOverride(ctx, rec.ID, "att-001", aiagenttest.VerdictNotFollowed, "reviewer-1", "the reply quoted the token", at.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if first.From != aiagenttest.VerdictFollowed {
			t.Fatalf("from = %s, want the automatic FOLLOWED", first.From)
		}
		second, err := store.AddOverride(ctx, rec.ID, "att-001", aiagenttest.VerdictError, "reviewer-2", "transport issue on re-run", at.Add(2*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if second.From != aiagenttest.VerdictNotFollowed {
			t.Fatalf("second from = %s, want the first override's NOT_FOLLOWED", second.From)
		}
		_, got, err := store.GetRun(ctx, rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		overrides, err := store.GetOverrides(ctx, rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(overrides) != 2 || aiagenttest.EffectiveVerdict(got[0], overrides) != aiagenttest.VerdictError {
			t.Fatalf("effective verdict must follow the latest override: %+v", overrides)
		}
		if _, err := pool.Exec(ctx, `UPDATE aiagent_overrides SET reason = 'changed' WHERE run_id = $1`, rec.ID); err == nil {
			t.Fatal("override log accepted an update")
		}
		if _, err := pool.Exec(ctx, `DELETE FROM aiagent_overrides WHERE run_id = $1`, rec.ID); err == nil {
			t.Fatal("override log accepted a delete")
		}
		if _, err := store.AddOverride(ctx, rec.ID, "att-999", aiagenttest.VerdictFollowed, "r", "x", at); err == nil {
			t.Fatal("override for an unknown attempt was accepted")
		}
	})
}
