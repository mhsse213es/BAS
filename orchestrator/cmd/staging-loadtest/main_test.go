package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSubmitRunReturnsTheRunIDAndReportsRefusals(t *testing.T) {
	status := http.StatusCreated
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/runs" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"runId":"run-7"}`))
	}))
	defer srv.Close()
	cfg := &Config{OrchestratorURL: srv.URL, ScenarioID: "s", Concurrency: 3}

	waves := runConcurrentWave(cfg, 1)
	if len(waves) != 3 {
		t.Fatalf("timings = %d, want one per job", len(waves))
	}
	for _, w := range waves {
		if w.Err != nil || w.RunID != "run-7" {
			t.Fatalf("job %d: id=%q err=%v", w.JobNum, w.RunID, w.Err)
		}
	}

	status = http.StatusInternalServerError
	if id, err := submitRun(cfg); err == nil || id != "" {
		t.Fatalf("a refused submission returned id=%q err=%v", id, err)
	}
}
