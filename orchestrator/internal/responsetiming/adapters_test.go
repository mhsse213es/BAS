package responsetiming

import (
	"testing"
	"time"

	"github.com/audspect/bas/internal/controlval"
	"github.com/audspect/bas/internal/detectverify"
	"github.com/audspect/bas/internal/rwresponse"
)

func TestRunStartedIsTheAttackClock(t *testing.T) {
	rows := []RunEventRow{
		{RunID: "r1", Seq: 1, Type: "run_started", TS: t0, Authenticated: true},
		{RunID: "r1", Seq: 2, Type: "step_completed", TS: t0.Add(time.Minute), Authenticated: true},
	}
	evs := FromRunEvents(rows)
	if len(evs) != 1 || evs[0].Kind != KindAttackInitiated || !evs[0].Verified || evs[0].EvidenceRef != "run:r1#1" {
		t.Fatalf("attack clock: %+v", evs)
	}
}

func TestUnauthenticatedRunStartIsNotVerified(t *testing.T) {
	evs := FromRunEvents([]RunEventRow{{RunID: "r1", Seq: 1, Type: "run_started", TS: t0, Authenticated: false}})
	if len(evs) != 1 || evs[0].Verified {
		t.Fatalf("unauthenticated start must not verify: %+v", evs)
	}
}

func TestRunStartWithoutTimeIsSkipped(t *testing.T) {
	if evs := FromRunEvents([]RunEventRow{{RunID: "r1", Seq: 1, Type: "run_started", Authenticated: true}}); len(evs) != 0 {
		t.Fatalf("zero-time start produced an event: %+v", evs)
	}
}

func TestDetectedAlertsBecomeVerifiedDetections(t *testing.T) {
	res := detectverify.VerifyResult{Verdict: "Detected", MatchedAlerts: []detectverify.MatchedAlert{
		{AlertID: "a1", Timestamp: t0.Add(2 * time.Minute)},
		{AlertID: "a2", Timestamp: t0.Add(4 * time.Minute)},
		{AlertID: "", Timestamp: t0.Add(1 * time.Minute)}, // no id: skipped
		{AlertID: "a3"}, // no time: skipped
	}}
	evs := FromDetection("splunk", res)
	if len(evs) != 2 {
		t.Fatalf("got %d detections, want 2: %+v", len(evs), evs)
	}
	for _, e := range evs {
		if e.Kind != KindDetection || !e.Verified || e.Source != "detection:splunk" {
			t.Fatalf("detection event: %+v", e)
		}
	}
}

func TestNotDetectedYieldsNothing(t *testing.T) {
	res := detectverify.VerifyResult{Verdict: "NotDetected", MatchedAlerts: []detectverify.MatchedAlert{{AlertID: "a1", Timestamp: t0}}}
	if evs := FromDetection("splunk", res); len(evs) != 0 {
		t.Fatalf("NotDetected produced events: %+v", evs)
	}
}

func TestOnlyPassCountsAsContainment(t *testing.T) {
	at := t0.Add(3 * time.Minute)
	for _, v := range []controlval.Verdict{controlval.VerdictFail, controlval.VerdictError, controlval.VerdictSkipped} {
		if evs := FromContainment(rwresponse.DimensionEvidence{Verdict: v, CreatedAt: at, Action: "isolate"}); len(evs) != 0 {
			t.Fatalf("%s counted as containment", v)
		}
	}
	evs := FromContainment(rwresponse.DimensionEvidence{Verdict: controlval.VerdictPass, CreatedAt: at, Action: "isolate"})
	if len(evs) != 1 || evs[0].Kind != KindContainment || !evs[0].Verified || evs[0].EvidenceRef != "action:isolate" {
		t.Fatalf("PASS containment: %+v", evs)
	}
}

func TestContainmentWithoutTimeIsSkipped(t *testing.T) {
	if evs := FromContainment(rwresponse.DimensionEvidence{Verdict: controlval.VerdictPass, Action: "isolate"}); len(evs) != 0 {
		t.Fatalf("zero-time containment: %+v", evs)
	}
}

func TestAdaptersFeedMeasureEndToEnd(t *testing.T) {
	var evs []Event
	evs = append(evs, FromRunEvents([]RunEventRow{{RunID: "r1", Seq: 1, Type: "run_started", TS: t0, Authenticated: true}})...)
	evs = append(evs, FromDetection("splunk", detectverify.VerifyResult{Verdict: "Detected", MatchedAlerts: []detectverify.MatchedAlert{{AlertID: "a1", Timestamp: t0.Add(3 * time.Minute)}}})...)
	evs = append(evs, FromContainment(rwresponse.DimensionEvidence{Verdict: controlval.VerdictPass, CreatedAt: t0.Add(20 * time.Minute), Action: "isolate"})...)
	rep, err := Measure(evs, DefaultSLA())
	if err != nil {
		t.Fatal(err)
	}
	if s := stage(t, rep, KindDetection); s.Status != StatusMet || *s.Elapsed != 3*time.Minute {
		t.Fatalf("detection: %+v", s)
	}
	if s := stage(t, rep, KindContainment); s.Status != StatusBreached {
		t.Fatalf("containment at 20m against a 15m SLA should be BREACHED: %+v", s)
	}
	if s := stage(t, rep, KindResponse); s.Status != StatusNotMeasured {
		t.Fatalf("response has no adapter yet and must be NOT_MEASURED: %+v", s)
	}
}
