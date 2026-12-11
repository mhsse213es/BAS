package redis

import (
	"context"

	"audspect/agent/dbprobe/nosql"
)

// Redis has no built-in audit log (docs/dbsim-nosql-madcat-plan.md Phase
// 5): this correctly represents the product, not a bug to fix later.
func (a *Adapter) CollectAudit(context.Context, string) ([]nosql.AuditEvent, error) {
	return nil, nosql.ErrAuditUnsupported
}
