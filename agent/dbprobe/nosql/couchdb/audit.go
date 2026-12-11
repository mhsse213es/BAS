package couchdb

import (
	"context"

	"audspect/agent/dbprobe/nosql"
)

// auditFindMaxHits bounds how many audit records a single query can return;
// the caller never needs more than enough to prove the marker was recorded.
const auditFindMaxHits = 50

// CollectAudit looks for the marker in the configured audit-log source. With
// no source configured it returns nosql.ErrAuditUnsupported: the caller must
// report AuditUnsupported, never a false absence of evidence (a source that
// was queried and found nothing).
// docs/dbsim-nosql-madcat-plan.md Phase 2: CouchDB has no built-in audit log,
// so this depends entirely on SetAuditLog having been configured against
// whatever the deployment uses (e.g. an external log aggregator, itself
// stored as CouchDB documents with "user" and "line" fields).
func (a *Adapter) CollectAudit(ctx context.Context, marker string) ([]nosql.AuditEvent, error) {
	if a.auditLog == "" {
		return nil, nosql.ErrAuditUnsupported
	}
	path := "/" + a.auditLog + "/_find"
	body := map[string]any{
		"selector": map[string]any{"line": map[string]any{"$regex": marker}},
		"limit":    auditFindMaxHits,
	}
	var result struct {
		Docs []struct {
			User string `json:"user"`
			Line string `json:"line"`
		} `json:"docs"`
	}
	if err := a.adminJSON(ctx, "POST", path, body, &result); err != nil {
		return nil, err
	}
	out := make([]nosql.AuditEvent, 0, len(result.Docs))
	for _, h := range result.Docs {
		out = append(out, nosql.AuditEvent{Principal: h.User, Statement: h.Line, Source: a.auditLog})
	}
	return out, nil
}
