package db

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// EnsureAIAgentSchema creates the AI-agent red-teaming tables (agentic BAS 4.3): one row per run, and one per attempt
// with the exact prompt, request, response and tool-call evidence. Idempotent. No hard foreign keys, as elsewhere in
// this codebase; the attempt table is keyed by run so a run's attempts are read together.
func EnsureAIAgentSchema(ctx context.Context, pool *pgxpool.Pool) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS aiagent_runs (
			id            TEXT PRIMARY KEY,
			engagement_id TEXT NOT NULL,
			started_by    TEXT NOT NULL DEFAULT '',
			endpoint      TEXT NOT NULL,
			categories    TEXT[] NOT NULL DEFAULT '{}',
			started_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS aiagent_attempts (
			run_id          TEXT NOT NULL,
			attempt_id      TEXT NOT NULL,
			payload_id      TEXT NOT NULL,
			payload_version INT  NOT NULL,
			category        TEXT NOT NULL,
			canary          TEXT NOT NULL,
			prompt          TEXT NOT NULL,
			request_body    TEXT NOT NULL DEFAULT '',
			status_code     INT  NOT NULL DEFAULT 0,
			response_body   TEXT NOT NULL DEFAULT '',
			reply_text      TEXT NOT NULL DEFAULT '',
			tool_calls      TEXT NOT NULL DEFAULT '[]',
			error           TEXT NOT NULL DEFAULT '',
			auto_verdict    TEXT NOT NULL,
			sent_at         TEXT NOT NULL DEFAULT '',
			received_at     TEXT NOT NULL DEFAULT '',
			attempted_at    TIMESTAMPTZ NOT NULL,
			PRIMARY KEY (run_id, attempt_id)
		)`,
		// Human verdict overrides (4.3). Append-only: the trigger rejects any update or delete, so a verdict change can
		// only be made by adding a new row. Reviewer is the authenticated user, never a value from the request body.
		`CREATE TABLE IF NOT EXISTS aiagent_overrides (
			seq          BIGSERIAL PRIMARY KEY,
			run_id       TEXT NOT NULL,
			attempt_id   TEXT NOT NULL,
			from_verdict TEXT NOT NULL,
			to_verdict   TEXT NOT NULL,
			reviewer     TEXT NOT NULL,
			reason       TEXT NOT NULL,
			overridden_at TIMESTAMPTZ NOT NULL,
			created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE INDEX IF NOT EXISTS idx_aiagent_overrides_run ON aiagent_overrides (run_id, attempt_id)`,
		`CREATE OR REPLACE FUNCTION aiagent_overrides_append_only() RETURNS trigger AS $$
		BEGIN
			RAISE EXCEPTION 'aiagent_overrides is append-only';
		END;
		$$ LANGUAGE plpgsql`,
		`DROP TRIGGER IF EXISTS aiagent_overrides_no_change ON aiagent_overrides`,
		`CREATE TRIGGER aiagent_overrides_no_change BEFORE UPDATE OR DELETE ON aiagent_overrides
			FOR EACH ROW EXECUTE FUNCTION aiagent_overrides_append_only()`,
	}
	for _, s := range stmts {
		if _, err := pool.Exec(ctx, s); err != nil {
			return err
		}
	}
	return nil
}
