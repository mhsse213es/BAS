package responsetiming

import "time"

// StepClock is the start time of the step a detection belongs to, as recorded in the run's events. It is
// the same kind of clock as the existing mttdMs (the step's own execution time), so it is comparable with it.
type StepClock struct {
	TechniqueID string
	StartedAt   []time.Time // every step_completed event for the technique in the run
}

// DetectionFromStep returns the time from the matched step to the detection, when the step can be identified.
// It is identified only when the run has exactly one step for that technique and the detection is not before
// that step. Otherwise it returns nil with the reason, rather than guessing which step a detection belongs to.
func DetectionFromStep(detection Event, clock StepClock) (*time.Duration, string) {
	if detection.Kind != KindDetection || !detection.Verified {
		return nil, "no verified detection"
	}
	switch len(clock.StartedAt) {
	case 0:
		return nil, "no recorded step for technique " + clock.TechniqueID
	case 1:
	default:
		return nil, "more than one step for technique " + clock.TechniqueID + "; the step cannot be identified"
	}
	elapsed := detection.At.UTC().Sub(clock.StartedAt[0].UTC())
	if elapsed < 0 {
		return nil, "detection is before the recorded step"
	}
	return &elapsed, ""
}
