package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/audspect/bas/internal/auth"
	"github.com/audspect/bas/internal/models"
	"github.com/audspect/bas/internal/responsetiming"
)

// Response-timing SLAs (agentic BAS 4.2). Stored fleet-wide in fleet_settings. When nothing is stored, the provisional
// product defaults apply (detection 5, response 10, containment 15 minutes). Values are validated before storage.

const fleetResponseTimingSLAKey = "response_timing_sla"

// maxResponseTimingSLA bounds any one SLA: a day. A longer limit would not measure response at all.
const maxResponseTimingSLA = 24 * time.Hour

type responseTimingSLAReq struct {
	DetectionMs   *int64 `json:"detectionMs"`
	ResponseMs    *int64 `json:"responseMs"`
	ContainmentMs *int64 `json:"containmentMs"`
}

// effectiveResponseTimingSLA returns the stored SLA, or the defaults, and whether it is configured.
func (h *Handler) effectiveResponseTimingSLA(ctx context.Context) (responsetiming.SLA, bool) {
	sla := responsetiming.DefaultSLA()
	var raw []byte
	err := h.db.QueryRow(ctx, `SELECT value::text FROM fleet_settings WHERE key = $1`, fleetResponseTimingSLAKey).Scan(&raw)
	if err != nil || len(raw) == 0 {
		return sla, false
	}
	var stored struct {
		DetectionMs   int64 `json:"detectionMs"`
		ResponseMs    int64 `json:"responseMs"`
		ContainmentMs int64 `json:"containmentMs"`
	}
	if json.Unmarshal(raw, &stored) != nil {
		return sla, false
	}
	return responsetiming.SLA{
		Detection:   time.Duration(stored.DetectionMs) * time.Millisecond,
		Response:    time.Duration(stored.ResponseMs) * time.Millisecond,
		Containment: time.Duration(stored.ContainmentMs) * time.Millisecond,
	}, true
}

// validateResponseTimingSLA requires all three values, each positive and at most a day.
func validateResponseTimingSLA(req responseTimingSLAReq) (responsetiming.SLA, string) {
	if req.DetectionMs == nil || req.ResponseMs == nil || req.ContainmentMs == nil {
		return responsetiming.SLA{}, `"detectionMs", "responseMs" and "containmentMs" are all required`
	}
	for name, v := range map[string]int64{"detectionMs": *req.DetectionMs, "responseMs": *req.ResponseMs, "containmentMs": *req.ContainmentMs} {
		if v <= 0 || time.Duration(v)*time.Millisecond > maxResponseTimingSLA {
			return responsetiming.SLA{}, name + " must be greater than 0 and at most 24 hours"
		}
	}
	return responsetiming.SLA{
		Detection:   time.Duration(*req.DetectionMs) * time.Millisecond,
		Response:    time.Duration(*req.ResponseMs) * time.Millisecond,
		Containment: time.Duration(*req.ContainmentMs) * time.Millisecond,
	}, ""
}

// GET /api/fleet/response-timing-sla -> the effective SLAs and whether they are configured. Any signed-in user.
func (h *Handler) GetFleetResponseTimingSLA(w http.ResponseWriter, r *http.Request) {
	sla, configured := h.effectiveResponseTimingSLA(r.Context())
	jsonOK(w, map[string]any{
		"detectionMs": sla.Detection.Milliseconds(), "responseMs": sla.Response.Milliseconds(),
		"containmentMs": sla.Containment.Milliseconds(), "configured": configured,
	})
}

// PUT /api/fleet/response-timing-sla   body {"detectionMs","responseMs","containmentMs"}. Admin-only (route group).
func (h *Handler) SetFleetResponseTimingSLA(w http.ResponseWriter, r *http.Request) {
	var req responseTimingSLAReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	sla, msg := validateResponseTimingSLA(req)
	if msg != "" {
		jsonError(w, msg, http.StatusBadRequest)
		return
	}
	actorID := ""
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		actorID = claims.UserID
	}
	value, _ := json.Marshal(map[string]int64{
		"detectionMs": sla.Detection.Milliseconds(), "responseMs": sla.Response.Milliseconds(), "containmentMs": sla.Containment.Milliseconds(),
	})
	if _, err := h.db.Exec(r.Context(), `
		INSERT INTO fleet_settings (key, value, updated_by, updated_at) VALUES ($1, $2, $3, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
		fleetResponseTimingSLAKey, value, actorID); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.auditLog(r, "fleet.response_timing_sla", "fleet", map[string]any{"detectionMs": sla.Detection.Milliseconds(), "responseMs": sla.Response.Milliseconds(), "containmentMs": sla.Containment.Milliseconds()}, "ok")
	h.hub.BroadcastBrowsers(models.WSMessage{Type: models.MsgAgentUpdate})
	jsonOK(w, map[string]any{"detectionMs": sla.Detection.Milliseconds(), "responseMs": sla.Response.Milliseconds(), "containmentMs": sla.Containment.Milliseconds()})
}
