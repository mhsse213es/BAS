package responsetiming

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/audspect/bas/internal/detectverify"
	"github.com/audspect/bas/internal/verification"
)

// VerificationReader is the read side of the verification store that the detection loader needs.
// *verification.Store satisfies it.
type VerificationReader interface {
	CurrentForRun(ctx context.Context, runID string) (map[string]verification.Record, error)
	ListEvidence(ctx context.Context, verificationID string) ([]verification.Evidence, error)
	EvidenceBytes(ctx context.Context, ev verification.Evidence) ([]byte, error)
}

// matchedAlertsSuffix names the evidence file detectverify attaches to each verification (see
// detectverify.attachMatchedAlertEvidence: "<provider>-matched-alerts.json").
const matchedAlertsSuffix = "-matched-alerts.json"

// DetectionsFromStore returns one verified detection event per run expectation that an analyst APPROVED as
// Detected, timed at the alert the analyst chose (Record.AlertID) as it appears in the matched-alert evidence.
// Rules:
//   - Only active, Approved, Detected records count. Pending or NotDetected records do not.
//   - A record without an alert id is not timed: the analyst did not name the alert.
//   - The alert's own timestamp is the detection time. The record's VerifiedAt is the analyst's time and is not used.
//   - A record whose alert is missing from the evidence, or has no timestamp, yields nothing.
func DetectionsFromStore(ctx context.Context, store VerificationReader, runID string) ([]Event, error) {
	details, err := DetectionDetailsFromStore(ctx, store, runID)
	if err != nil {
		return nil, err
	}
	out := make([]Event, 0, len(details))
	for _, d := range details {
		out = append(out, d.Event)
	}
	return out, nil
}

// DetectionDetail is a verified detection with the technique of the record it came from.
type DetectionDetail struct {
	Event       Event
	TechniqueID string
}

// DetectionDetailsFromStore is DetectionsFromStore, also returning each detection's technique (needed for the
// step clock).
func DetectionDetailsFromStore(ctx context.Context, store VerificationReader, runID string) ([]DetectionDetail, error) {
	recs, err := store.CurrentForRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	var out []DetectionDetail
	for _, rec := range recs {
		if rec.Result != verification.ResultDetected || rec.WorkflowState != verification.StateApproved || rec.AlertID == "" {
			continue
		}
		alert, ok, err := matchedAlert(ctx, store, rec)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, DetectionDetail{TechniqueID: rec.TechniqueID, Event: Event{
			Kind: KindDetection, At: alert.Timestamp, Source: "detection:" + rec.Provider,
			EvidenceRef: "alert:" + alert.AlertID, Verified: true,
		}})
	}
	return out, nil
}

// matchedAlert finds the record's alert in its matched-alert evidence file.
func matchedAlert(ctx context.Context, store VerificationReader, rec verification.Record) (detectverify.MatchedAlert, bool, error) {
	evs, err := store.ListEvidence(ctx, rec.ID)
	if err != nil {
		return detectverify.MatchedAlert{}, false, err
	}
	for _, ev := range evs {
		if !strings.HasSuffix(ev.DisplayFilename, matchedAlertsSuffix) {
			continue
		}
		raw, err := store.EvidenceBytes(ctx, ev)
		if err != nil {
			return detectverify.MatchedAlert{}, false, err
		}
		var alerts []detectverify.MatchedAlert
		if err := json.Unmarshal(raw, &alerts); err != nil {
			continue // a damaged evidence file yields no timing rather than a guess
		}
		for _, a := range alerts {
			if a.AlertID == rec.AlertID && !a.Timestamp.IsZero() {
				return a, true, nil
			}
		}
	}
	return detectverify.MatchedAlert{}, false, nil
}
