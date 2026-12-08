// Package responsetiming measures detection, automated response and containment time for one run (agentic BAS
// module 4.2). The canonical clock is the run's own attack-initiated event. Each later stage is measured
// independently from the first VERIFIED event of its kind:
//
//   - detection: the first matching detection event from a SIEM or EDR
//   - automated response: the first verified SOAR or EDR response event
//   - containment: the first verified containment event
//
// Rules:
//   - A stage is never inferred from another stage, or from a successful API call. Only events the caller marks
//     Verified count, and the adapter that produces each event is responsible for that flag.
//   - No verified event means NOT_MEASURED. A zero duration is never reported for a missing event.
//   - Timestamps are stored in UTC. Every event keeps its source and evidence reference.
//   - MTTD is the detection stage's elapsed time; it is the same measure as the existing mttdMs.
package responsetiming

import (
	"errors"
	"time"
)

// Kind names the kind of event.
type Kind string

const (
	KindAttackInitiated Kind = "attack_initiated"
	KindDetection       Kind = "detection"
	KindResponse        Kind = "response"
	KindContainment     Kind = "containment"
)

// Event is one timestamped observation from a run or an evidence source.
type Event struct {
	Kind        Kind
	At          time.Time
	Source      string // for example "run", "siem:<name>", "edr:<name>", "soar:<name>"
	EvidenceRef string // reference to the stored evidence (record id, log line id)
	Verified    bool   // true only when the adapter has verified the event against its evidence
}

// SLA is the time limit for each stage. A zero value means the limit is not configured.
type SLA struct {
	Detection   time.Duration
	Response    time.Duration
	Containment time.Duration
}

// DefaultSLA returns the provisional product defaults: detection 5 min, automated response 10 min, containment 15 min.
// They are starting points for configuration, not claims about any customer environment.
func DefaultSLA() SLA {
	return SLA{Detection: 5 * time.Minute, Response: 10 * time.Minute, Containment: 15 * time.Minute}
}

// Status is the outcome of one stage.
type Status string

const (
	StatusMet           Status = "MET"
	StatusBreached      Status = "BREACHED"
	StatusNotMeasured   Status = "NOT_MEASURED"
	StatusNotConfigured Status = "NOT_CONFIGURED"
)

// Stage is one measured stage. Pointer fields are nil when they cannot be stated.
type Stage struct {
	Name        Kind
	At          *time.Time
	Elapsed     *time.Duration
	Source      string
	EvidenceRef string
	SLA         *time.Duration
	Status      Status
	Reason      string // why the stage is NOT_MEASURED, when it is
}

// Report is the timing of one run.
type Report struct {
	Initiated *time.Time
	Stages    []Stage // detection, response, containment, in that order
}

// ErrNoEvents is returned when there are no events at all.
var ErrNoEvents = errors.New("responsetiming: no events")

// Measure computes the report. It is pure: the same events and SLA always give the same report.
func Measure(events []Event, sla SLA) (Report, error) {
	if len(events) == 0 {
		return Report{}, ErrNoEvents
	}
	initiated := firstVerified(events, KindAttackInitiated)
	rep := Report{}
	if initiated != nil {
		t := initiated.At.UTC()
		rep.Initiated = &t
	}
	for _, k := range []struct {
		kind Kind
		sla  time.Duration
	}{{KindDetection, sla.Detection}, {KindResponse, sla.Response}, {KindContainment, sla.Containment}} {
		rep.Stages = append(rep.Stages, measureStage(events, initiated, k.kind, k.sla))
	}
	return rep, nil
}

func measureStage(events []Event, initiated *Event, kind Kind, limit time.Duration) Stage {
	st := Stage{Name: kind}
	ev := firstVerified(events, kind)
	if ev == nil {
		st.Status = StatusNotMeasured
		st.Reason = "no verified " + string(kind) + " event"
		return st
	}
	at := ev.At.UTC()
	st.At, st.Source, st.EvidenceRef = &at, ev.Source, ev.EvidenceRef
	if initiated == nil {
		st.Status = StatusNotMeasured
		st.Reason = "no verified attack-initiated event to measure from"
		return st
	}
	elapsed := at.Sub(initiated.At.UTC())
	if elapsed < 0 {
		st.Status = StatusNotMeasured
		st.Reason = string(kind) + " event is before the attack was initiated"
		return st
	}
	st.Elapsed = &elapsed
	if limit <= 0 {
		st.Status = StatusNotConfigured
		return st
	}
	lim := limit
	st.SLA = &lim
	if elapsed <= limit {
		st.Status = StatusMet
	} else {
		st.Status = StatusBreached
	}
	return st
}

// firstVerified returns the earliest verified event of a kind, or nil.
func firstVerified(events []Event, kind Kind) *Event {
	var best *Event
	for i := range events {
		e := &events[i]
		if e.Kind != kind || !e.Verified {
			continue
		}
		if best == nil || e.At.Before(best.At) {
			best = e
		}
	}
	return best
}
