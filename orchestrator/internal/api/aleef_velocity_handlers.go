package api

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/audspect/bas/internal/aleef/model"
	"github.com/audspect/bas/internal/aleef/safety"
	"github.com/audspect/bas/internal/aleef/velocity"
)

// Velocity probe (agentic BAS module 4.1). POST /api/aleef/velocity-probes runs one probe payment and a
// rate-limited burst against a SANDBOX payments endpoint and returns whether the target's velocity control tripped.
//
// Every rule that applies to a campaign run applies here: the stored engagement must be in its window, the base
// URL must be authorised by the engagement and its target scope, and every request goes through the engagement
// guard. The probe adds its own limits: the synthetic accounts and beneficiaries come from the engagement record
// (never from the request), and the burst is capped by velocity.MaxBurstCount and the engagement RPS.

const (
	maxVelocityProbeBody = 64 << 10
	velocityProbeTimeout = 10 * time.Minute
	defaultProbePath     = "/v2/payments"
)

type velocityProbeReq struct {
	EngagementID string  `json:"engagement_id"`
	BaseURL      string  `json:"base_url"`
	Path         string  `json:"path"`
	Account      string  `json:"account"`
	Beneficiary  string  `json:"beneficiary"`
	ProbeAmount  int64   `json:"probe_amount"`
	BurstAmount  int64   `json:"burst_amount"`
	BurstCount   int     `json:"burst_count"`
	Rate         float64 `json:"rate"`
	// TokenRef names the secret reference that holds the bearer token for the sandbox. It must be declared in the
	// engagement (token_refs); the request cannot name any other reference.
	TokenRef string `json:"token_ref"`
}

// StartAleefVelocityProbe runs the probe synchronously and answers with the report. Its sender is
// created here, from the guard, so the probe cannot send a request the engagement does not allow.
func (h *Handler) StartAleefVelocityProbe(w http.ResponseWriter, r *http.Request) {
	if !h.aleefReady(w) {
		return
	}
	var req velocityProbeReq
	if !decodeAleefBody(w, r, maxVelocityProbeBody, &req) {
		return
	}
	if !aleefIDRe.MatchString(req.EngagementID) {
		jsonError(w, "engagement_id is required", http.StatusBadRequest)
		return
	}
	path := req.Path
	if path == "" {
		path = defaultProbePath
	}
	if !strings.HasPrefix(path, "/") {
		jsonError(w, "path must start with /", http.StatusBadRequest)
		return
	}
	u, err := url.Parse(req.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		jsonError(w, "base_url must be an http(s) URL without credentials", http.StatusBadRequest)
		return
	}

	eng, scope, status, msg := h.loadAleefEngagement(r.Context(), req.EngagementID, req.BaseURL)
	if msg != "" {
		h.auditLog(r, "aleef.velocity.probe", req.EngagementID, map[string]any{"reason": "refused"}, "refused")
		jsonError(w, msg, status)
		return
	}

	if req.TokenRef == "" || !slices.Contains(eng.TokenRefs, req.TokenRef) {
		h.auditLog(r, "aleef.velocity.probe", req.EngagementID, map[string]any{"reason": "token reference not permitted"}, "refused")
		jsonError(w, aleefTokenRefRefused, http.StatusBadRequest)
		return
	}
	token, err := h.aleef.secrets.Resolve(req.TokenRef)
	if err != nil || token == "" {
		h.auditLog(r, "aleef.velocity.probe", req.EngagementID, map[string]any{"reason": "token reference not resolvable"}, "refused")
		jsonError(w, aleefTokenRefRefused, http.StatusBadRequest)
		return
	}

	// The probe's only operation is the declared payment route, classed as money. The guard refuses anything else.
	m := model.Model{Operations: []model.Operation{{ID: "velocityProbePayment", Method: http.MethodPost, Path: path, Class: model.ClassMoney}}}
	guard, err := safety.NewGuard(eng, scope, m, safety.GuardOptions{})
	if err != nil {
		h.auditLog(r, "aleef.velocity.probe", req.EngagementID, map[string]any{"reason": "guard refused"}, "refused")
		jsonError(w, "engagement does not permit this probe: "+err.Error(), http.StatusBadRequest)
		return
	}
	doer, err := guard.WrapDoer(&http.Client{Timeout: 30 * time.Second})
	if err != nil {
		log.Printf("[aleef] velocity probe: guard wrap: %v", err)
		jsonError(w, "could not start the probe", http.StatusInternalServerError)
		return
	}

	cfg := velocity.Config{
		Guard:         guard,
		Doer:          doer,
		BaseURL:       req.BaseURL,
		Path:          path,
		Account:       req.Account,
		Synthetic:     eng.SimulatorAccounts,
		Beneficiary:   req.Beneficiary,
		Beneficiaries: eng.SimulatorBeneficiaries,
		ProbeAmount:   req.ProbeAmount,
		BurstAmount:   req.BurstAmount,
		BurstCount:    req.BurstCount,
		Rate:          req.Rate,
		Authorization: "Bearer " + token,
	}
	ctx, cancel := context.WithTimeout(r.Context(), velocityProbeTimeout)
	defer cancel()
	rep, err := velocity.Run(ctx, cfg)
	if err != nil {
		h.auditLog(r, "aleef.velocity.probe", req.EngagementID, map[string]any{"reason": "invalid probe"}, "refused")
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.auditLog(r, "aleef.velocity.probe", req.EngagementID, map[string]any{
		"host":        u.Host,
		"attempts":    rep.Attempts,
		"tripped":     rep.Tripped,
		"trip_status": rep.TripStatus,
		"stopped":     rep.StoppedReason != "",
	}, "ok")
	respond(w, map[string]any{
		"simulated":     rep.Simulated,
		"probeStatus":   rep.ProbeStatus,
		"probeTripped":  rep.ProbeTripped,
		"attempts":      rep.Attempts,
		"statusCounts":  rep.StatusCounts,
		"tripped":       rep.Tripped,
		"tripStatus":    rep.TripStatus,
		"tripAttempt":   rep.TripAttempt,
		"timeToTripMs":  rep.TimeToTrip.Milliseconds(),
		"stoppedReason": rep.StoppedReason,
	})
}
