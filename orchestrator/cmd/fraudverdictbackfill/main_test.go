package main

import (
	"context"
	"testing"

	"github.com/audspect/bas/internal/testutil"
)

// A dry run must change nothing; -apply must fold the stored fraud verdict into the result, and a second pass must
// then find nothing left to do. Needs Docker (throwaway Postgres). Skipped with -short.
func TestBackfillDryRunThenApplyIsIdempotent(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker")
	}
	ctx := context.Background()
	pool := testutil.NewTestDB(t).Pool
	if _, err := pool.Exec(ctx, `INSERT INTO agents (agent_id) VALUES ('a1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scenario_runs (id, scenario_id, agent_id, status, results) VALUES
		('r1','s','a1','completed','[{"id":"x","result":"pass","fraudControl":{"verdict":"FAIL","reason":"no alert"}}]')`); err != nil {
		t.Fatal(err)
	}
	stored := func() (v string) {
		if err := pool.QueryRow(ctx, `SELECT results->0->>'result' FROM scenario_runs WHERE id='r1'`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	changed, scored, err := backfill(ctx, pool, false)
	if err != nil || len(changed) != 1 || scored != 0 {
		t.Fatalf("dry run: changed=%v scored=%d err=%v", changed, scored, err)
	}
	if got := stored(); got != "pass" {
		t.Fatalf("dry run wrote to the database: result=%q", got)
	}
	if _, _, err := backfill(ctx, pool, true); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != "fail" {
		t.Fatalf("result after apply = %q, want fail", got)
	}
	if again, _, err := backfill(ctx, pool, true); err != nil || len(again) != 0 {
		t.Fatalf("second apply: changed=%v err=%v", again, err)
	}
}
