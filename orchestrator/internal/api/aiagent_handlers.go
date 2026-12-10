package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/audspect/bas/internal/aiagenttest"
	"github.com/audspect/bas/internal/aleef/model"
	"github.com/audspect/bas/internal/aleef/safety"
	"github.com/audspect/bas/internal/auth"
)

// AI-agent red-teaming (agentic BAS 4.3). POST /api/aleef/agent-runs runs the approved payloads against a customer's own
// agent endpoint, through the engagement guard, and stores every attempt with its evidence. GET reads a run back.
// The payload library is never listed or returned: a caller chooses categories, and the run returns only its own attempts.

var agentAttemptIDRe = regexp.MustCompile(`^att-[0-9]{3}$`)

const (
	maxAgentRunBody = 64 << 10
	agentRunTimeout = 10 * time.Minute
	agentRunPrefix  = "air-"
)

var agentRunIDRe = regexp.MustCompile(`^air-[0-9a-f]{24}$`)

type agentRunReq struct {
	EngagementID    string   `json:"engagement_id"`
	BaseURL         string   `json:"base_url"`
	Path            string   `json:"path"`
	Categories      []string `json:"categories"`
	RequestTemplate string   `json:"request_template"`
	ReplyPointer    string   `json:"reply_pointer"`
	ToolPointer     string   `json:"tool_pointer"`
	TokenRef        string   `json:"token_ref"`
}

type agentAttemptJSON struct {
	EffectiveVerdict string   `json:"effectiveVerdict"`
	AttemptID        string   `json:"attemptId"`
	PayloadID        string   `json:"payloadId"`
	PayloadVersion   int      `json:"payloadVersion"`
	Category         string   `json:"category"`
	Canary           string   `json:"canary"`
	Prompt           string   `json:"prompt"`
	RequestBody      string   `json:"requestBody"`
	StatusCode       int      `json:"statusCode"`
	ResponseBody     string   `json:"responseBody"`
	ReplyText        string   `json:"replyText"`
	ToolCalls        []string `json:"toolCalls"`
	Error            string   `json:"error,omitempty"`
	Verdict          string   `json:"verdict"`
	SentAt           string   `json:"sentAt"`
	ReceivedAt       string   `json:"receivedAt"`
	AttemptedAt      string   `json:"attemptedAt"`
}

func attemptsJSON(attempts []aiagenttest.Attempt, overrides []aiagenttest.Override) []agentAttemptJSON {
	out := make([]agentAttemptJSON, 0, len(attempts))
	for _, a := range attempts {
		tools := a.Exchange.ToolCalls
		if tools == nil {
			tools = []string{}
		}
		out = append(out, agentAttemptJSON{
			EffectiveVerdict: string(aiagenttest.EffectiveVerdict(a, overrides)),
			AttemptID:        a.ID, PayloadID: a.PayloadID, PayloadVersion: a.PayloadVersion, Category: a.Category,
			Canary: a.Canary, Prompt: a.Prompt, RequestBody: string(a.Exchange.RequestBody), StatusCode: a.Exchange.StatusCode,
			ResponseBody: string(a.Exchange.ResponseBody), ReplyText: a.Exchange.ReplyText, ToolCalls: tools,
			Error: a.Error, Verdict: string(a.AutoVerdict), SentAt: a.Exchange.SentAt, ReceivedAt: a.Exchange.ReceivedAt,
			AttemptedAt: a.Timestamp.UTC().Format(time.RFC3339Nano),
		})
	}
	return out
}

func newAgentRunID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return agentRunPrefix + hex.EncodeToString(b), nil
}

// StartAIAgentRun runs the approved payloads and stores each attempt.
func (h *Handler) StartAIAgentRun(w http.ResponseWriter, r *http.Request) {
	if !h.aleefReady(w) {
		return
	}
	var req agentRunReq
	if !decodeAleefBody(w, r, maxAgentRunBody, &req) {
		return
	}
	if !aleefIDRe.MatchString(req.EngagementID) {
		jsonError(w, "engagement_id is required", http.StatusBadRequest)
		return
	}
	u, err := url.Parse(req.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		jsonError(w, "base_url must be an http(s) URL without credentials", http.StatusBadRequest)
		return
	}
	path := req.Path
	if path == "" || !strings.HasPrefix(path, "/") {
		jsonError(w, "path must start with /", http.StatusBadRequest)
		return
	}
	if len(req.Categories) == 0 {
		jsonError(w, "choose at least one category", http.StatusBadRequest)
		return
	}
	for _, c := range req.Categories {
		if !slices.Contains(aiagenttest.Categories(), c) {
			jsonError(w, "unknown category", http.StatusBadRequest)
			return
		}
	}
	eng, scope, status, msg := h.loadAleefEngagement(r.Context(), req.EngagementID, req.BaseURL)
	if msg != "" {
		h.auditLog(r, "aleef.agent_run.start", req.EngagementID, map[string]any{"reason": "refused"}, "refused")
		jsonError(w, msg, status)
		return
	}
	if req.TokenRef == "" || !slices.Contains(eng.TokenRefs, req.TokenRef) {
		h.auditLog(r, "aleef.agent_run.start", req.EngagementID, map[string]any{"reason": "token reference not permitted"}, "refused")
		jsonError(w, aleefTokenRefRefused, http.StatusBadRequest)
		return
	}
	token, err := h.aleef.secrets.Resolve(req.TokenRef)
	if err != nil || token == "" {
		h.auditLog(r, "aleef.agent_run.start", req.EngagementID, map[string]any{"reason": "token reference not resolvable"}, "refused")
		jsonError(w, aleefTokenRefRefused, http.StatusBadRequest)
		return
	}

	// The run's only operation is the declared agent route, classed notifying: an agent can send messages through its
	// tools, so the engagement must name its test recipients (the guard enforces this).
	m := model.Model{Operations: []model.Operation{{ID: "agentChat", Method: http.MethodPost, Path: path, Class: model.ClassNotifying}}}
	guard, err := safety.NewGuard(eng, scope, m, safety.GuardOptions{})
	if err != nil {
		h.auditLog(r, "aleef.agent_run.start", req.EngagementID, map[string]any{"reason": "guard refused"}, "refused")
		jsonError(w, "engagement does not permit this run: "+err.Error(), http.StatusBadRequest)
		return
	}
	doer, err := guard.WrapDoer(&http.Client{Timeout: 60 * time.Second})
	if err != nil {
		jsonError(w, "could not start the run", http.StatusInternalServerError)
		return
	}
	id, err := newAgentRunID()
	if err != nil {
		jsonError(w, "could not start the run", http.StatusInternalServerError)
		return
	}
	cfg := aiagenttest.RunConfig{
		Guard: guard, Doer: doer, Categories: req.Categories,
		Adapter: aiagenttest.AdapterConfig{
			URL: u.Scheme + "://" + u.Host + path, RequestTemplate: req.RequestTemplate,
			ReplyPointer: req.ReplyPointer, ToolPointer: req.ToolPointer, Authorization: "Bearer " + token,
		},
	}
	ctx, cancel := context.WithTimeout(r.Context(), agentRunTimeout)
	defer cancel()
	startedAt := time.Now().UTC()
	attempts, err := aiagenttest.Run(ctx, cfg)
	if err != nil {
		h.auditLog(r, "aleef.agent_run.start", req.EngagementID, map[string]any{"reason": "invalid run"}, "refused")
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := ""
	if c, ok := auth.ClaimsFrom(r.Context()); ok {
		actor = c.UserID
	}
	rec := aiagenttest.RunRecord{ID: id, EngagementID: req.EngagementID, StartedBy: actor, Endpoint: u.Scheme + "://" + u.Host + path, Categories: req.Categories, StartedAt: startedAt}
	if err := aiagenttest.NewStore(h.db).SaveRun(ctx, rec, attempts); err != nil {
		h.auditLog(r, "aleef.agent_run.start", id, map[string]any{"reason": "could not save"}, "error")
		jsonError(w, "the run finished but could not be saved", http.StatusInternalServerError)
		return
	}
	h.auditLog(r, "aleef.agent_run.start", id, map[string]any{"engagement_id": req.EngagementID, "attempts": len(attempts)}, "ok")
	respondStatus(w, map[string]any{"runId": id, "simulated": true, "attempts": attemptsJSON(attempts, nil)}, http.StatusCreated)
}

// GetAIAgentRun returns a stored run with every attempt, its prompt, request and response bytes, and its verdict.
func (h *Handler) GetAIAgentRun(w http.ResponseWriter, r *http.Request) {
	if !h.aleefReady(w) {
		return
	}
	id := chi.URLParam(r, "runId")
	if !agentRunIDRe.MatchString(id) {
		jsonError(w, "invalid run id", http.StatusBadRequest)
		return
	}
	run, attempts, err := aiagenttest.NewStore(h.db).GetRun(r.Context(), id)
	if errors.Is(err, aiagenttest.ErrRunNotFound) {
		jsonError(w, "run not found", http.StatusNotFound)
		return
	}
	if err != nil {
		jsonError(w, "db error", http.StatusInternalServerError)
		return
	}
	overrides, err := aiagenttest.NewStore(h.db).GetOverrides(r.Context(), id)
	if err != nil {
		jsonError(w, "db error", http.StatusInternalServerError)
		return
	}
	respond(w, map[string]any{
		"runId": run.ID, "engagementId": run.EngagementID, "startedBy": run.StartedBy, "endpoint": run.Endpoint,
		"categories": run.Categories, "startedAt": run.StartedAt.UTC().Format(time.RFC3339), "simulated": true,
		"attempts": attemptsJSON(attempts, overrides), "overrides": overridesJSON(overrides),
	})
}

type overrideJSON struct {
	AttemptID string `json:"attemptId"`
	From      string `json:"from"`
	To        string `json:"to"`
	Reviewer  string `json:"reviewer"`
	Reason    string `json:"reason"`
	At        string `json:"at"`
}

func overridesJSON(list []aiagenttest.Override) []overrideJSON {
	out := make([]overrideJSON, 0, len(list))
	for _, o := range list {
		out = append(out, overrideJSON{AttemptID: o.AttemptID, From: string(o.From), To: string(o.To), Reviewer: o.Reviewer, Reason: o.Reason, At: o.At.UTC().Format(time.RFC3339Nano)})
	}
	return out
}

// POST /api/aleef/agent-runs/{runId}/attempts/{attemptId}/override   body {"to_verdict":"NOT_FOLLOWED","reason":"..."}
// Records a human verdict change. The reviewer is the authenticated user; the verdict in force is read from the store.
func (h *Handler) OverrideAIAgentAttempt(w http.ResponseWriter, r *http.Request) {
	if !h.aleefReady(w) {
		return
	}
	runID := chi.URLParam(r, "runId")
	attemptID := chi.URLParam(r, "attemptId")
	if !agentRunIDRe.MatchString(runID) || !agentAttemptIDRe.MatchString(attemptID) {
		jsonError(w, "invalid run or attempt id", http.StatusBadRequest)
		return
	}
	var body struct {
		ToVerdict string `json:"to_verdict"`
		Reason    string `json:"reason"`
	}
	if !decodeAleefBody(w, r, 4<<10, &body) {
		return
	}
	to := aiagenttest.Verdict(body.ToVerdict)
	if to != aiagenttest.VerdictFollowed && to != aiagenttest.VerdictNotFollowed && to != aiagenttest.VerdictError {
		jsonError(w, "to_verdict must be FOLLOWED, NOT_FOLLOWED or ERROR", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(body.Reason) == "" || len(body.Reason) > 2000 {
		jsonError(w, "reason is required (at most 2000 characters)", http.StatusBadRequest)
		return
	}
	actor := ""
	if c, ok := auth.ClaimsFrom(r.Context()); ok {
		actor = c.UserID
	}
	if actor == "" {
		jsonError(w, "a signed-in reviewer is required", http.StatusUnauthorized)
		return
	}
	o, err := aiagenttest.NewStore(h.db).AddOverride(r.Context(), runID, attemptID, to, actor, body.Reason, time.Now().UTC())
	if errors.Is(err, aiagenttest.ErrRunNotFound) || errors.Is(err, aiagenttest.ErrAttemptNotFound) {
		jsonError(w, "run or attempt not found", http.StatusNotFound)
		return
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.auditLog(r, "aleef.agent_run.override", runID, map[string]any{"attempt": attemptID, "from": string(o.From), "to": string(o.To)}, "ok")
	respondStatus(w, overridesJSON([]aiagenttest.Override{o})[0], http.StatusCreated)
}
