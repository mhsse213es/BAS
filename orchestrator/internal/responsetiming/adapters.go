package responsetiming

import (
	"strconv"
	"time"

	"github.com/audspect/bas/internal/controlval"
	"github.com/audspect/bas/internal/detectverify"
	"github.com/audspect/bas/internal/rwresponse"
)

// Adapters turn each evidence source into Events. An adapter sets Verified only when the source has already
// verified the record; it never infers one. Response (automated SOAR/EDR action) has no adapter yet, so that stage
// stays NOT_MEASURED until one is added.

// RunEventRow is one stored run event. Authenticated is true only for events ingested over the agent's
// certificate-checked path (the batch was refused unless the run belonged to that agent).
type RunEventRow struct {
	RunID         string
	Seq           int64
	Type          string
	TS            time.Time
	Authenticated bool
}

// FromRunEvents yields the attack-initiated event from the run's own "run_started" event.
func FromRunEvents(rows []RunEventRow) []Event {
	var out []Event
	for _, r := range rows {
		if r.Type != "run_started" || r.TS.IsZero() {
			continue
		}
		out = append(out, Event{
			Kind: KindAttackInitiated, At: r.TS, Source: "run",
			EvidenceRef: "run:" + r.RunID + "#" + strconv.FormatInt(r.Seq, 10), Verified: r.Authenticated,
		})
	}
	return out
}

// FromDetection yields one detection event per matched alert with a timestamp and an id. A NotDetected result
// yields nothing.
func FromDetection(provider string, res detectverify.VerifyResult) []Event {
	if res.Verdict != "Detected" {
		return nil
	}
	var out []Event
	for _, a := range res.MatchedAlerts {
		if a.Timestamp.IsZero() || a.AlertID == "" {
			continue
		}
		out = append(out, Event{
			Kind: KindDetection, At: a.Timestamp, Source: "detection:" + provider,
			EvidenceRef: "alert:" + a.AlertID, Verified: true,
		})
	}
	return out
}

// FromContainment yields a containment event only when the control verdict is PASS (the control stopped the attack)
// and the evidence has a time. FAIL, ERROR and SKIPPED never count.
func FromContainment(ev rwresponse.DimensionEvidence) []Event {
	if ev.Verdict != controlval.VerdictPass || ev.CreatedAt.IsZero() {
		return nil
	}
	return []Event{{
		Kind: KindContainment, At: ev.CreatedAt, Source: "rwresponse",
		EvidenceRef: "action:" + ev.Action, Verified: true,
	}}
}
