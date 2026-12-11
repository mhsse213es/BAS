package hdfs

import (
	"context"

	"audspect/agent/dbprobe/nosql"
)

// HDFS's audit log is shipped via log4j to a SIEM, not exposed over
// WebHDFS (docs/dbsim-nosql-madcat-plan.md Phase 6): the same honest call
// made for Cassandra, MongoDB and Redis, not a bug to fix later.
func (a *Adapter) CollectAudit(context.Context, string) ([]nosql.AuditEvent, error) {
	return nil, nosql.ErrAuditUnsupported
}
