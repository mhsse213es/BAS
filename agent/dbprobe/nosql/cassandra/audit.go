package cassandra

import (
	"context"

	"audspect/agent/dbprobe/nosql"
)

// CollectAudit always reports nosql.ErrAuditUnsupported. Cassandra's full
// query logger (the mechanism that would carry a marker-tagged statement)
// writes to each node's own local binary log, not a table readable over
// CQL; there is no generic query this adapter could run against an
// arbitrary deployment to read it back. This is a structural limitation of
// the engine, documented the same way the plan already accepts for Redis,
// not a gap to close later.
func (a *Adapter) CollectAudit(context.Context, string) ([]nosql.AuditEvent, error) {
	return nil, nosql.ErrAuditUnsupported
}
