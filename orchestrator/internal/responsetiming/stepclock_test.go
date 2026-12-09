package responsetiming

import (
	"testing"
	"time"
)

func TestStepClockWhenStepIsUnique(t *testing.T) {
	det := Event{Kind: KindDetection, At: t0.Add(5 * time.Minute), Verified: true}
	d, reason := DetectionFromStep(det, StepClock{TechniqueID: "T1059", StartedAt: []time.Time{t0.Add(2 * time.Minute)}})
	if d == nil || *d != 3*time.Minute || reason != "" {
		t.Fatalf("unique step: %v %q", d, reason)
	}
}

func TestStepClockRefusesAmbiguousOrMissingStep(t *testing.T) {
	det := Event{Kind: KindDetection, At: t0.Add(5 * time.Minute), Verified: true}
	if d, r := DetectionFromStep(det, StepClock{TechniqueID: "T1059", StartedAt: []time.Time{t0, t0.Add(time.Minute)}}); d != nil || r == "" {
		t.Fatalf("two steps must not be guessed: %v %q", d, r)
	}
	if d, r := DetectionFromStep(det, StepClock{TechniqueID: "T1059"}); d != nil || r == "" {
		t.Fatalf("no step must not be guessed: %v %q", d, r)
	}
}

func TestStepClockRefusesDetectionBeforeStep(t *testing.T) {
	det := Event{Kind: KindDetection, At: t0, Verified: true}
	if d, r := DetectionFromStep(det, StepClock{TechniqueID: "T1059", StartedAt: []time.Time{t0.Add(time.Minute)}}); d != nil || r == "" {
		t.Fatalf("detection before its step: %v %q", d, r)
	}
}

func TestStepClockNeedsVerifiedDetection(t *testing.T) {
	det := Event{Kind: KindDetection, At: t0.Add(time.Minute), Verified: false}
	if d, _ := DetectionFromStep(det, StepClock{TechniqueID: "T1", StartedAt: []time.Time{t0}}); d != nil {
		t.Fatal("unverified detection timed")
	}
}
