package responsetiming

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func at(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }

func ev(k Kind, minutes int, verified bool) Event {
	return Event{Kind: k, At: at(minutes), Source: "test:" + string(k), EvidenceRef: "ref-" + string(k), Verified: verified}
}

func stage(t *testing.T, r Report, k Kind) Stage {
	t.Helper()
	for _, s := range r.Stages {
		if s.Name == k {
			return s
		}
	}
	t.Fatalf("no stage %s", k)
	return Stage{}
}

func TestAllStagesMetWithinSLA(t *testing.T) {
	r, err := Measure([]Event{
		ev(KindAttackInitiated, 0, true), ev(KindDetection, 3, true), ev(KindResponse, 8, true), ev(KindContainment, 12, true),
	}, DefaultSLA())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []Kind{KindDetection, KindResponse, KindContainment} {
		if s := stage(t, r, k); s.Status != StatusMet {
			t.Fatalf("%s: status %s, want MET", k, s.Status)
		}
	}
	if d := *stage(t, r, KindDetection).Elapsed; d != 3*time.Minute {
		t.Fatalf("detection elapsed %v, want 3m", d)
	}
}

func TestBreachReportsElapsedAndLimit(t *testing.T) {
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindDetection, 9, true)}, DefaultSLA())
	s := stage(t, r, KindDetection)
	if s.Status != StatusBreached || *s.Elapsed != 9*time.Minute || *s.SLA != 5*time.Minute {
		t.Fatalf("detection breach: %+v", s)
	}
}

func TestMissingEventIsNotMeasuredNeverZero(t *testing.T) {
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindDetection, 2, true)}, DefaultSLA())
	for _, k := range []Kind{KindResponse, KindContainment} {
		s := stage(t, r, k)
		if s.Status != StatusNotMeasured || s.Elapsed != nil || s.At != nil {
			t.Fatalf("%s without an event must be NOT_MEASURED with no time: %+v", k, s)
		}
	}
}

func TestUnverifiedEventsAreIgnored(t *testing.T) {
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindResponse, 4, false)}, DefaultSLA())
	if s := stage(t, r, KindResponse); s.Status != StatusNotMeasured {
		t.Fatalf("unverified response counted: %+v", s)
	}
}

func TestResponseIsNotInferredFromDetection(t *testing.T) {
	// a detection with no response must not make the response stage MET
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindDetection, 1, true)}, DefaultSLA())
	if s := stage(t, r, KindResponse); s.Status == StatusMet {
		t.Fatal("response inferred from detection")
	}
	if s := stage(t, r, KindContainment); s.Status == StatusMet {
		t.Fatal("containment inferred from detection")
	}
}

func TestResponseIsMeasuredWithoutDetection(t *testing.T) {
	// independent measurement: a response is reported even when no detection event exists
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindResponse, 6, true)}, DefaultSLA())
	if s := stage(t, r, KindResponse); s.Status != StatusMet || *s.Elapsed != 6*time.Minute {
		t.Fatalf("independent response: %+v", s)
	}
	if s := stage(t, r, KindDetection); s.Status != StatusNotMeasured {
		t.Fatalf("detection should be NOT_MEASURED: %+v", s)
	}
}

func TestEarliestVerifiedEventIsUsed(t *testing.T) {
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindDetection, 7, true), ev(KindDetection, 2, true)}, DefaultSLA())
	if d := *stage(t, r, KindDetection).Elapsed; d != 2*time.Minute {
		t.Fatalf("detection elapsed %v, want the earliest (2m)", d)
	}
}

func TestEventBeforeInitiationIsNotMeasured(t *testing.T) {
	r, _ := Measure([]Event{ev(KindAttackInitiated, 5, true), ev(KindDetection, 1, true)}, DefaultSLA())
	s := stage(t, r, KindDetection)
	if s.Status != StatusNotMeasured || s.Elapsed != nil {
		t.Fatalf("event before the attack must not produce a time: %+v", s)
	}
}

func TestNoInitiationMeansNothingIsTimed(t *testing.T) {
	r, _ := Measure([]Event{ev(KindDetection, 2, true)}, DefaultSLA())
	s := stage(t, r, KindDetection)
	if s.Status != StatusNotMeasured || s.Elapsed != nil {
		t.Fatalf("no attack-initiated event: %+v", s)
	}
	if r.Initiated != nil {
		t.Fatal("initiated must be nil")
	}
}

func TestSLANotConfiguredKeepsElapsed(t *testing.T) {
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindDetection, 4, true)}, SLA{})
	s := stage(t, r, KindDetection)
	if s.Status != StatusNotConfigured || s.Elapsed == nil || *s.Elapsed != 4*time.Minute || s.SLA != nil {
		t.Fatalf("unconfigured SLA: %+v", s)
	}
}

func TestSLAEdgeIsMet(t *testing.T) {
	r, _ := Measure([]Event{ev(KindAttackInitiated, 0, true), ev(KindDetection, 5, true)}, DefaultSLA())
	if s := stage(t, r, KindDetection); s.Status != StatusMet {
		t.Fatalf("exactly at the limit should be MET: %+v", s)
	}
}

func TestTimesAreUTCAndEvidenceKept(t *testing.T) {
	loc := time.FixedZone("UTC+5:30", 5*3600+30*60)
	init := Event{Kind: KindAttackInitiated, At: t0.In(loc), Source: "run", EvidenceRef: "run-1", Verified: true}
	det := Event{Kind: KindDetection, At: at(2).In(loc), Source: "siem:splunk", EvidenceRef: "alert-9", Verified: true}
	r, _ := Measure([]Event{init, det}, DefaultSLA())
	s := stage(t, r, KindDetection)
	if s.At.Location() != time.UTC || s.Source != "siem:splunk" || s.EvidenceRef != "alert-9" {
		t.Fatalf("UTC or evidence not kept: %+v", s)
	}
	if *s.Elapsed != 2*time.Minute {
		t.Fatalf("elapsed across zones: %v", *s.Elapsed)
	}
	if r.Initiated.Location() != time.UTC {
		t.Fatal("initiated must be UTC")
	}
}

func TestNoEventsIsAnError(t *testing.T) {
	if _, err := Measure(nil, DefaultSLA()); err != ErrNoEvents {
		t.Fatalf("err = %v, want ErrNoEvents", err)
	}
}

func TestDefaultSLAValues(t *testing.T) {
	d := DefaultSLA()
	if d.Detection != 5*time.Minute || d.Response != 10*time.Minute || d.Containment != 15*time.Minute {
		t.Fatalf("defaults: %+v", d)
	}
}
