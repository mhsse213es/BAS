package mongodb

import (
	"context"

	"audspect/agent/dbprobe/nosql"
)

// MongoDB's audit log is an Enterprise/Atlas-only feature with no
// universally queryable surface this agent can rely on across arbitrary
// deployments (docs/dbsim-nosql-madcat-plan.md Phase 4), so this is
// reported unsupported rather than built against an unverified design -
// the same honest call Phase 3 made for Cassandra.
func (a *Adapter) CollectAudit(context.Context, string) ([]nosql.AuditEvent, error) {
	return nil, nosql.ErrAuditUnsupported
}
