package api

import (
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/audspect/bas/internal/db"
	"github.com/audspect/bas/internal/responsetiming"
	"github.com/audspect/bas/internal/rwresponse"
)

// GET /api/runs/{runId}/response-timing
//
// Measures detection, automated response and containment for one run from recorded evidence (agentic BAS 4.2).
// Each stage comes only from verified evidence: the run's run_started event (certificate-checked ingestion),
// completed vendor-confirmed response actions, analyst-approved detections timed at their alert, and PASS
// containment verdicts. A stage with no verified evidence is NOT_MEASURED; it is never reported as zero or PASS.

var responseTimingRunRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type responseTimingStageJSON struct {
	Stage       string  `json:"stage"`
	Status      string  `json:"status"`
	At          *string `json:"at,omitempty"`
	ElapsedMs   *int64  `json:"elapsedMs,omitempty"`
	SLAMs       *int64  `json:"slaMs,omitempty"`
	Source      string  `json:"source,omitempty"`
	EvidenceRef string  `json:"evidenceRef,omitempty"`
	Reason      string  `json:"reason,omitempty"`
	// DetectionFromStepMs is set on the detection stage only: the time from the matched step's own start to the
	// detection, the same clock as the existing mttdMs. Null, with StepClockReason, when the step cannot be identified.
	DetectionFromStepMs *int64 `json:"detectionFromStepMs"`
	StepClockReason     string `json:"stepClockReason,omitempty"`
}

func (h *Handler) GetRunResponseTiming(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	runID := chi.URLParam(r, "runId")
	if !responseTimingRunRe.MatchString(runID) {
		jsonError(w, "invalid run id", http.StatusBadRequest)
		return
	}
	var events []responsetiming.Event

	// Attack initiated: run_started rows. The only insert into run_events is the certificate-checked event
	// ingestion, so every stored row counts as authenticated.
	startRows, err := h.db.Query(ctx, `SELECT run_id, seq, type, ts FROM run_events
		WHERE run_id = $1 AND type = 'run_started' ORDER BY seq`, runID)
	if err != nil {
		jsonError(w, "db error", http.StatusInternalServerError)
		return
	}
	var starts []responsetiming.RunEventRow
	for startRows.Next() {
		var row responsetiming.RunEventRow
		if err := startRows.Scan(&row.RunID, &row.Seq, &row.Type, &row.TS); err != nil {
			startRows.Close()
			jsonError(w, "db error", http.StatusInternalServerError)
			return
		}
		row.Authenticated = true
		starts = append(starts, row)
	}
	startRows.Close()
	events = append(events, responsetiming.FromRunEvents(starts)...)

	// Automated response: completed actions for this run.
	actRows, err := h.db.Query(ctx, `SELECT id, run_id, connector_id, status, vendor_request_id, completed_at
		FROM action_requests WHERE run_id = $1`, runID)
	if err != nil {
		jsonError(w, "db error", http.StatusInternalServerError)
		return
	}
	var acts []responsetiming.ResponseActionRow
	for actRows.Next() {
		var a responsetiming.ResponseActionRow
		var completed *time.Time
		if err := actRows.Scan(&a.ID, &a.RunID, &a.Connector, &a.Status, &a.VendorRequestID, &completed); err != nil {
			actRows.Close()
			jsonError(w, "db error", http.StatusInternalServerError)
			return
		}
		if completed != nil {
			a.CompletedAt = *completed
		}
		acts = append(acts, a)
	}
	actRows.Close()
	events = append(events, responsetiming.FromResponseActions(acts)...)

	// Detection: approved verification records, timed at the alert the analyst named.
	var details []responsetiming.DetectionDetail
	if h.verification != nil {
		var err error
		details, err = responsetiming.DetectionDetailsFromStore(ctx, h.verification, runID)
		if err != nil {
			jsonError(w, "could not read verification records", http.StatusInternalServerError)
			return
		}
		for _, d := range details {
			events = append(events, d.Event)
		}
	}

	// Step clock: each technique's step_completed events in this run, for detectionFromStepMs.
	stepRows, err := h.db.Query(ctx, `SELECT technique_id, ts FROM run_events
		WHERE run_id = $1 AND type = 'step_completed' ORDER BY seq`, runID)
	if err != nil {
		jsonError(w, "db error", http.StatusInternalServerError)
		return
	}
	stepsByTechnique := map[string][]time.Time{}
	for stepRows.Next() {
		var tech string
		var ts time.Time
		if err := stepRows.Scan(&tech, &ts); err != nil {
			stepRows.Close()
			jsonError(w, "db error", http.StatusInternalServerError)
			return
		}
		stepsByTechnique[tech] = append(stepsByTechnique[tech], ts)
	}
	stepRows.Close()

	// Containment: PASS control verdicts recorded for this run's capability attempts.
	attempts, err := db.RWCapabilityAttempts(ctx, h.db, runID)
	if err != nil {
		jsonError(w, "db error", http.StatusInternalServerError)
		return
	}
	for _, row := range rwresponse.BuildEffectivenessReport(attempts, nil).Rows {
		if row.Containment != nil {
			events = append(events, responsetiming.FromContainment(*row.Containment)...)
		}
	}

	sla, slaConfigured := h.effectiveResponseTimingSLA(ctx)
	slaJSON := map[string]int64{"detectionMs": sla.Detection.Milliseconds(), "responseMs": sla.Response.Milliseconds(), "containmentMs": sla.Containment.Milliseconds()}
	if len(events) == 0 {
		jsonOK(w, map[string]any{"runId": runID, "sla": slaJSON, "slaConfigured": slaConfigured, "stages": notMeasuredStages("no evidence recorded for this run")})
		return
	}
	rep, err := responsetiming.Measure(events, sla)
	if err != nil {
		jsonError(w, "could not measure the run", http.StatusInternalServerError)
		return
	}
	// The earliest verified detection is the one the detection stage reports; its step clock is computed the same way.
	var earliest *responsetiming.DetectionDetail
	for i := range details {
		if earliest == nil || details[i].Event.At.Before(earliest.Event.At) {
			earliest = &details[i]
		}
	}
	stages := make([]responseTimingStageJSON, 0, len(rep.Stages))
	for _, s := range rep.Stages {
		out := responseTimingStageJSON{Stage: string(s.Name), Status: string(s.Status), Source: s.Source, EvidenceRef: s.EvidenceRef, Reason: s.Reason}
		if s.Name == responsetiming.KindDetection && earliest != nil {
			clock := responsetiming.StepClock{TechniqueID: earliest.TechniqueID, StartedAt: stepsByTechnique[earliest.TechniqueID]}
			if d, reason := responsetiming.DetectionFromStep(earliest.Event, clock); d != nil {
				ms := d.Milliseconds()
				out.DetectionFromStepMs = &ms
			} else {
				out.StepClockReason = reason
			}
		}
		if s.At != nil {
			at := s.At.UTC().Format(time.RFC3339)
			out.At = &at
		}
		if s.Elapsed != nil {
			ms := s.Elapsed.Milliseconds()
			out.ElapsedMs = &ms
		}
		if s.SLA != nil {
			ms := s.SLA.Milliseconds()
			out.SLAMs = &ms
		}
		stages = append(stages, out)
	}
	jsonOK(w, map[string]any{"runId": runID, "sla": slaJSON, "slaConfigured": slaConfigured, "stages": stages})
}

func notMeasuredStages(reason string) []responseTimingStageJSON {
	var out []responseTimingStageJSON
	for _, k := range []string{"detection", "response", "containment"} {
		out = append(out, responseTimingStageJSON{Stage: k, Status: string(responsetiming.StatusNotMeasured), Reason: reason})
	}
	return out
}
