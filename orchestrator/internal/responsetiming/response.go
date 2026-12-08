package responsetiming

import "time"

// ResponseActionRow is one stored action request (action_requests). A response counts only when the connector
// reports it completed AND returns a vendor request id that the action was executed under.
type ResponseActionRow struct {
	ID              string
	RunID           string
	Connector       string
	Status          string // "completed", "failed", "dispatched", "requested"
	VendorRequestID string
	CompletedAt     time.Time
}

// StatusCompletedAction is the action_requests status of a finished action (internal/actions StatusCompleted).
const StatusCompletedAction = "completed"

// FromResponseActions yields one verified response event per completed, vendor-confirmed action that has a time.
// Dispatched, requested and failed actions yield nothing: dispatch is not a response, and a failure is not one.
func FromResponseActions(rows []ResponseActionRow) []Event {
	var out []Event
	for _, r := range rows {
		if r.Status != StatusCompletedAction || r.VendorRequestID == "" || r.CompletedAt.IsZero() {
			continue
		}
		out = append(out, Event{
			Kind: KindResponse, At: r.CompletedAt, Source: "epp:" + r.Connector,
			EvidenceRef: "action:" + r.ID, Verified: true,
		})
	}
	return out
}
