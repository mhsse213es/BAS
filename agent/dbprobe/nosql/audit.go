package nosql

import (
	"errors"

	"audspect/agent/protocol"
)

// ErrAuditUnsupported is returned by CollectAudit when no audit source is
// configured on the target. It must never be reported as "absent" (a source
// that was queried and found nothing): mirrors agent/dbprobe.ErrAuditUnsupported,
// duplicated rather than imported for the same reason nosql.Authorize
// duplicates dbsim.Authorize -- a disjoint module, not a conditional inside
// the relational package.
var ErrAuditUnsupported = errors.New("nosql: no audit source available")

// AuditStatusOf maps a CollectAudit result to the wire status
// (protocol.DBAudit*). An unknown error is always "error", never "absent": a
// failed collection proves nothing.
func AuditStatusOf(events []AuditEvent, err error) string {
	switch {
	case err == nil && len(events) > 0:
		return protocol.DBAuditFound
	case err == nil:
		return protocol.DBAuditAbsent
	case errors.Is(err, ErrAuditUnsupported):
		return protocol.DBAuditUnsupported
	}
	return protocol.DBAuditError
}
