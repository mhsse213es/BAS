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
	}
	for _, s := range stmts {
		if _, err := pool.Exec(ctx, s); err != nil {
			return err
		}
	}
	return nil
}
