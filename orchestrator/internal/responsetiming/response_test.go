package responsetiming

import (
	"testing"
	"time"
)

func TestCompletedVendorConfirmedActionIsAResponse(t *testing.T) {
	evs := FromResponseActions([]ResponseActionRow{{ID: "act-1", Connector: "crowdstrike", Status: "completed", VendorRequestID: "v-9", CompletedAt: t0.Add(4 * time.Minute)}})
	if len(evs) != 1 || evs[0].Kind != KindResponse || !evs[0].Verified || evs[0].Source != "epp:crowdstrike" || evs[0].EvidenceRef != "action:act-1" {
		t.Fatalf("response event: %+v", evs)
	}
}

func TestDispatchedAndFailedAreNotResponses(t *testing.T) {
	for _, st := range []string{"requested", "dispatched", "failed"} {
		if evs := FromResponseActions([]ResponseActionRow{{ID: "a", Connector: "c", Status: st, VendorRequestID: "v", CompletedAt: t0}}); len(evs) != 0 {
			t.Fatalf("%s counted as a response", st)
		}
	}
}

func TestCompletedWithoutVendorIdOrTimeIsNotVerified(t *testing.T) {
	if evs := FromResponseActions([]ResponseActionRow{{ID: "a", Connector: "c", Status: "completed", CompletedAt: t0}}); len(evs) != 0 {
		t.Fatal("no vendor request id must not verify")
	}
	if evs := FromResponseActions([]ResponseActionRow{{ID: "a", Connector: "c", Status: "completed", VendorRequestID: "v"}}); len(evs) != 0 {
		t.Fatal("no completion time must not verify")
	}
}

func TestResponseStageMeasuredFromActions(t *testing.T) {
	evs := append(FromRunEvents([]RunEventRow{{RunID: "r", Seq: 1, Type: "run_started", TS: t0, Authenticated: true}}),
		FromResponseActions([]ResponseActionRow{{ID: "a", Connector: "crowdstrike", Status: "completed", VendorRequestID: "v", CompletedAt: t0.Add(7 * time.Minute)}})...)
	rep, err := Measure(evs, DefaultSLA())
	if err != nil {
		t.Fatal(err)
	}
	if s := stage(t, rep, KindResponse); s.Status != StatusMet || *s.Elapsed != 7*time.Minute {
		t.Fatalf("response 7m vs 10m SLA should be MET: %+v", s)
	}
}
