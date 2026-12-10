package responsetiming

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/audspect/bas/internal/detectverify"
	"github.com/audspect/bas/internal/verification"
)

type fakeStore struct {
	recs     map[string]verification.Record
	evidence map[string][]verification.Evidence
	bytes    map[string][]byte
	err      error
}

func (f *fakeStore) CurrentForRun(ctx context.Context, runID string) (map[string]verification.Record, error) {
	return f.recs, f.err
}
func (f *fakeStore) ListEvidence(ctx context.Context, id string) ([]verification.Evidence, error) {
	return f.evidence[id], nil
}
func (f *fakeStore) EvidenceBytes(ctx context.Context, ev verification.Evidence) ([]byte, error) {
	return f.bytes[ev.ID], nil
}

func alertsJSON(t *testing.T, as ...detectverify.MatchedAlert) []byte {
	t.Helper()
	b, err := json.Marshal(as)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func approved(id, alertID string) verification.Record {
	return verification.Record{ID: id, ExpectationID: "exp-" + id, Provider: "splunk", Result: verification.ResultDetected,
		WorkflowState: verification.StateApproved, AlertID: alertID, VerifiedAt: t0.Add(time.Hour)}
}

func TestApprovedDetectionTakesTheAlertTimestamp(t *testing.T) {
	st := &fakeStore{
		recs:     map[string]verification.Record{"exp-1": approved("v1", "a1")},
		evidence: map[string][]verification.Evidence{"v1": {{ID: "e1", DisplayFilename: "splunk-matched-alerts.json"}}},
		bytes: map[string][]byte{"e1": alertsJSON(t,
			detectverify.MatchedAlert{AlertID: "a0", Timestamp: t0.Add(1 * time.Minute)},
			detectverify.MatchedAlert{AlertID: "a1", Timestamp: t0.Add(3 * time.Minute)})},
	}
	evs, err := DetectionsFromStore(context.Background(), st, "r1")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || !evs[0].At.Equal(t0.Add(3*time.Minute)) || evs[0].EvidenceRef != "alert:a1" || !evs[0].Verified || evs[0].Source != "detection:splunk" {
		t.Fatalf("detection event: %+v", evs)
	}
}

func TestPendingAndNotDetectedRecordsDoNotCount(t *testing.T) {
	pending := approved("v1", "a1")
	pending.WorkflowState = verification.StatePending
	notDetected := approved("v2", "a1")
	notDetected.Result = verification.ResultNotDetected
	st := &fakeStore{recs: map[string]verification.Record{"x": pending, "y": notDetected}}
	evs, _ := DetectionsFromStore(context.Background(), st, "r1")
	if len(evs) != 0 {
		t.Fatalf("unapproved or not-detected counted: %+v", evs)
	}
}

func TestRecordWithoutAlertIdIsNotTimed(t *testing.T) {
	st := &fakeStore{recs: map[string]verification.Record{"x": approved("v1", "")}}
	if evs, _ := DetectionsFromStore(context.Background(), st, "r1"); len(evs) != 0 {
		t.Fatal("no alert id must not be timed")
	}
}

func TestMissingOrUntimedAlertYieldsNothing(t *testing.T) {
	st := &fakeStore{
		recs:     map[string]verification.Record{"x": approved("v1", "a9")},
		evidence: map[string][]verification.Evidence{"v1": {{ID: "e1", DisplayFilename: "splunk-matched-alerts.json"}}},
		bytes:    map[string][]byte{"e1": alertsJSON(t, detectverify.MatchedAlert{AlertID: "a9"})}, // no timestamp
	}
	if evs, _ := DetectionsFromStore(context.Background(), st, "r1"); len(evs) != 0 {
		t.Fatalf("untimed alert produced an event: %+v", evs)
	}
}

func TestOtherEvidenceFilesAreIgnored(t *testing.T) {
	st := &fakeStore{
		recs:     map[string]verification.Record{"x": approved("v1", "a1")},
		evidence: map[string][]verification.Evidence{"v1": {{ID: "e1", DisplayFilename: "analyst-notes.pdf"}}},
		bytes:    map[string][]byte{"e1": alertsJSON(t, detectverify.MatchedAlert{AlertID: "a1", Timestamp: t0})},
	}
	if evs, _ := DetectionsFromStore(context.Background(), st, "r1"); len(evs) != 0 {
		t.Fatal("alerts read from a non-alert evidence file")
	}
}

func TestDamagedEvidenceIsNotGuessedAt(t *testing.T) {
	st := &fakeStore{
		recs:     map[string]verification.Record{"x": approved("v1", "a1")},
		evidence: map[string][]verification.Evidence{"v1": {{ID: "e1", DisplayFilename: "splunk-matched-alerts.json"}}},
		bytes:    map[string][]byte{"e1": []byte("{not json")},
	}
	if evs, _ := DetectionsFromStore(context.Background(), st, "r1"); len(evs) != 0 {
		t.Fatal("damaged evidence produced an event")
	}
}

func TestStoreErrorsAreReturned(t *testing.T) {
	st := &fakeStore{err: errors.New("db down")}
	if _, err := DetectionsFromStore(context.Background(), st, "r1"); err == nil {
		t.Fatal("store error must be returned")
	}
}

func TestDetectionStageMeasuredFromStore(t *testing.T) {
	st := &fakeStore{
		recs:     map[string]verification.Record{"x": approved("v1", "a1")},
		evidence: map[string][]verification.Evidence{"v1": {{ID: "e1", DisplayFilename: "splunk-matched-alerts.json"}}},
		bytes:    map[string][]byte{"e1": alertsJSON(t, detectverify.MatchedAlert{AlertID: "a1", Timestamp: t0.Add(4 * time.Minute)})},
	}
	dets, _ := DetectionsFromStore(context.Background(), st, "r1")
	evs := append(FromRunEvents([]RunEventRow{{RunID: "r1", Seq: 1, Type: "run_started", TS: t0, Authenticated: true}}), dets...)
	rep, _ := Measure(evs, DefaultSLA())
	if s := stage(t, rep, KindDetection); s.Status != StatusMet || *s.Elapsed != 4*time.Minute {
		t.Fatalf("detection from store: %+v", s)
	}
}
