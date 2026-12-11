package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFetchAndAnalyzeRunsComputesTheThreeDurationsAndSkipsFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/runs/run-1" {
			http.Error(w, "no such run", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"runId":"run-1","createdAt":"2026-01-01T00:00:00Z","startedAt":"2026-01-01T00:00:02Z","endedAt":"2026-01-01T00:00:07Z"}`))
	}))
	defer srv.Close()

	got := fetchAndAnalyzeRuns(&Config{OrchestratorURL: srv.URL, RunIDs: []string{"run-1", "missing"}})
	if len(got) != 1 {
		t.Fatalf("metrics = %d, want only the run that could be fetched", len(got))
	}
	m := got[0]
	if m.QueueWait != 2*time.Second || m.ExecutionDuration != 5*time.Second || m.TotalDuration != 7*time.Second {
		t.Fatalf("durations = %v %v %v, want 2s 5s 7s", m.QueueWait, m.ExecutionDuration, m.TotalDuration)
	}
	if sum := sumDurations(extractTotalDurations(got)); sum != 7*time.Second {
		t.Fatalf("sum = %v", sum)
	}
}

func TestTruncateID(t *testing.T) {
	if got := truncateID("0123456789abcdefXYZ"); got != "0123456789abcdef" {
		t.Fatalf("long id = %q", got)
	}
	if got := truncateID("short"); got != "short" {
		t.Fatalf("short id = %q", got)
	}
}
