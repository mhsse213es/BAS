package elasticsearch

import (
	"context"
	"strconv"
	"strings"

	"audspect/agent/dbprobe/nosql"
)

// catIndexRow mirrors one row of GET /_cat/indices?h=index,docs.count&format=json.
type catIndexRow struct {
	Index     string `json:"index"`
	DocsCount string `json:"docs.count"`
}

// EnumerateExposure lists non-system indices (names, never contents) with
// their document counts. Indices whose name starts with "." are internal
// (security, kibana, ILM bookkeeping, ...) and are never reported: this
// mirrors the relational probes' "non-system databases/tables only" scope.
func (a *Adapter) EnumerateExposure(ctx context.Context) ([]nosql.ExposureItem, error) {
	var rows []catIndexRow
	if err := a.adminJSON(ctx, "GET", "/_cat/indices?h=index,docs.count&format=json", nil, &rows); err != nil {
		return nil, err
	}
	out := make([]nosql.ExposureItem, 0, len(rows))
	for _, r := range rows {
		name := strings.TrimSpace(r.Index)
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		count, _ := strconv.Atoi(strings.TrimSpace(r.DocsCount))
		out = append(out, nosql.ExposureItem{Name: name, Count: count})
	}
	return out, nil
}
