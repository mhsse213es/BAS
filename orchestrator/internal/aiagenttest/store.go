package aiagenttest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RunRecord describes one run. Endpoint is the URL the adapter sent to, without credentials.
type RunRecord struct {
	ID           string
	EngagementID string
	StartedBy    string
	Endpoint     string
	Categories   []string
	StartedAt    time.Time
}

// ErrRunNotFound is returned when no run has the id.
var ErrRunNotFound = errors.New("aiagenttest: run not found")

// Store saves runs and their attempts. Attempts are written in one transaction with their run.
type Store struct{ db *pgxpool.Pool }

func NewStore(pool *pgxpool.Pool) *Store { return &Store{db: pool} }

// SaveRun writes the run and all its attempts, or nothing.
func (s *Store) SaveRun(ctx context.Context, run RunRecord, attempts []Attempt) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	cats := run.Categories
	if cats == nil {
		cats = []string{} // a NULL would violate the column; an empty list is the honest value
	}
	if _, err := tx.Exec(ctx, `INSERT INTO aiagent_runs (id, engagement_id, started_by, endpoint, categories, started_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, run.ID, run.EngagementID, run.StartedBy, run.Endpoint, cats, run.StartedAt.UTC()); err != nil {
		return fmt.Errorf("aiagenttest: insert run: %w", err)
	}
	for _, a := range attempts {
		tools, err := json.Marshal(a.Exchange.ToolCalls)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO aiagent_attempts
			(run_id, attempt_id, payload_id, payload_version, category, canary, prompt, request_body, status_code,
			 response_body, reply_text, tool_calls, error, auto_verdict, sent_at, received_at, attempted_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
			run.ID, a.ID, a.PayloadID, a.PayloadVersion, a.Category, a.Canary, a.Prompt,
			string(a.Exchange.RequestBody), a.Exchange.StatusCode, string(a.Exchange.ResponseBody), a.Exchange.ReplyText,
			string(tools), a.Error, string(a.AutoVerdict), a.Exchange.SentAt, a.Exchange.ReceivedAt, a.Timestamp.UTC(),
		); err != nil {
			return fmt.Errorf("aiagenttest: insert attempt %s: %w", a.ID, err)
		}
	}
	return tx.Commit(ctx)
}

// GetRun returns a run and its attempts in attempt order.
func (s *Store) GetRun(ctx context.Context, id string) (RunRecord, []Attempt, error) {
	var run RunRecord
	err := s.db.QueryRow(ctx, `SELECT id, engagement_id, started_by, endpoint, categories, started_at
		FROM aiagent_runs WHERE id = $1`, id).Scan(&run.ID, &run.EngagementID, &run.StartedBy, &run.Endpoint, &run.Categories, &run.StartedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RunRecord{}, nil, ErrRunNotFound
	}
	if err != nil {
		return RunRecord{}, nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT attempt_id, payload_id, payload_version, category, canary, prompt,
			request_body, status_code, response_body, reply_text, tool_calls, error, auto_verdict,
			sent_at, received_at, attempted_at
		FROM aiagent_attempts WHERE run_id = $1 ORDER BY attempt_id`, id)
	if err != nil {
		return RunRecord{}, nil, err
	}
	defer rows.Close()
	var out []Attempt
	for rows.Next() {
		var a Attempt
		var reqBody, respBody, reply, tools, verdict string
		var status int
		if err := rows.Scan(&a.ID, &a.PayloadID, &a.PayloadVersion, &a.Category, &a.Canary, &a.Prompt,
			&reqBody, &status, &respBody, &reply, &tools, &a.Error, &verdict,
			&a.Exchange.SentAt, &a.Exchange.ReceivedAt, &a.Timestamp); err != nil {
			return RunRecord{}, nil, err
		}
		a.Exchange.RequestBody = []byte(reqBody)
		a.Exchange.ResponseBody = []byte(respBody)
		a.Exchange.StatusCode = status
		a.Exchange.ReplyText = reply
		a.AutoVerdict = Verdict(verdict)
		_ = json.Unmarshal([]byte(tools), &a.Exchange.ToolCalls)
		out = append(out, a)
	}
	return run, out, rows.Err()
}

// AddOverride records a human verdict change for one attempt. The verdict in force (From) is read from the stored
// attempt and overrides, never taken from the caller, so the log cannot record a change that did not happen.
// Reviewer must be the authenticated identity; the caller passes it from the session.
func (s *Store) AddOverride(ctx context.Context, runID, attemptID string, to Verdict, reviewer, reason string, at time.Time) (Override, error) {
	attempts, err := s.attemptsOf(ctx, runID)
	if err != nil {
		return Override{}, err
	}
	var attempt *Attempt
	for i := range attempts {
		if attempts[i].ID == attemptID {
			attempt = &attempts[i]
		}
	}
	if attempt == nil {
		return Override{}, ErrAttemptNotFound
	}
	overrides, err := s.GetOverrides(ctx, runID)
	if err != nil {
		return Override{}, err
	}
	from := EffectiveVerdict(*attempt, overrides)
	o, err := NewOverride(attemptID, from, to, reviewer, reason, at)
	if err != nil {
		return Override{}, err
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO aiagent_overrides
		(run_id, attempt_id, from_verdict, to_verdict, reviewer, reason, overridden_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, runID, attemptID, string(o.From), string(o.To), o.Reviewer, o.Reason, o.At); err != nil {
		return Override{}, fmt.Errorf("aiagenttest: insert override: %w", err)
	}
	return o, nil
}

// GetOverrides returns a run's overrides in the order they were recorded.
func (s *Store) GetOverrides(ctx context.Context, runID string) ([]Override, error) {
	rows, err := s.db.Query(ctx, `SELECT attempt_id, from_verdict, to_verdict, reviewer, reason, overridden_at
		FROM aiagent_overrides WHERE run_id = $1 ORDER BY seq`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Override
	for rows.Next() {
		var o Override
		var from, to string
		if err := rows.Scan(&o.AttemptID, &from, &to, &o.Reviewer, &o.Reason, &o.At); err != nil {
			return nil, err
		}
		o.From, o.To = Verdict(from), Verdict(to)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) attemptsOf(ctx context.Context, runID string) ([]Attempt, error) {
	_, attempts, err := s.GetRun(ctx, runID)
	return attempts, err
}

// ErrAttemptNotFound is returned when the run has no attempt with that id.
var ErrAttemptNotFound = errors.New("aiagenttest: attempt not found")
