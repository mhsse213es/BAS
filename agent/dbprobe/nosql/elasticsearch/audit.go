package elasticsearch

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

// auditSearchMaxHits bounds how many audit records a single query can
// return; the caller never needs more than enough to prove the marker was
// recorded.
const auditSearchMaxHits = 50

type esSearchHit struct {
	Source struct {
		Message   string `json:"message"`
		User      string `json:"user.name"`
		Timestamp string `json:"@timestamp"`
	} `json:"_source"`
}

type esSearchResponse struct {
	Hits struct {
		Hits []esSearchHit `json:"hits"`
	} `json:"hits"`
}

// CollectAudit searches the configured audit index (SetAuditIndex) for
// records mentioning marker. An unconfigured target returns an empty,
// error-free result: the caller reads that together with Capabilities (no
// AuditSources) as "unsupported", never as "absent" (absence only means
// something when a real source was actually queried).
func (a *Adapter) CollectAudit(ctx context.Context, marker string) ([]nosql.AuditEvent, error) {
	if a.auditIndex == "" {
		return nil, nil
	}
	query := map[string]any{
		"size":  auditSearchMaxHits,
		"query": map[string]any{"match_phrase": map[string]any{"message": marker}},
	}
	var resp esSearchResponse
	if err := a.adminJSON(ctx, "GET", "/"+a.auditIndex+"/_search", query, &resp); err != nil {
		return nil, fmt.Errorf("elasticsearch: collect audit: %w", err)
	}
	out := make([]nosql.AuditEvent, 0, len(resp.Hits.Hits))
	for _, h := range resp.Hits.Hits {
		out = append(out, nosql.AuditEvent{
			Principal: h.Source.User,
			Statement: h.Source.Message,
			Source:    a.auditIndex,
		})
	}
	return out, nil
}
