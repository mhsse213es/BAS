package couchdb

import (
	"context"
	"strings"

	"audspect/agent/dbprobe/nosql"
)

// EnumerateExposure lists non-system databases (names, never contents).
// CouchDB's own internal databases (_users, _replicator, _global_changes,
// ...) are always prefixed "_" and are never reported, mirroring the
// relational probes' "non-system databases/tables only" scope. Document
// counts are not fetched here: GET /_all_dbs carries names only, and a
// per-database GET to learn doc_count would multiply the request count by
// the number of databases found, which the lab-scope boundary does not need.
func (a *Adapter) EnumerateExposure(ctx context.Context) ([]nosql.ExposureItem, error) {
	var names []string
	if err := a.adminJSON(ctx, "GET", "/_all_dbs", nil, &names); err != nil {
		return nil, err
	}
	out := make([]nosql.ExposureItem, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || strings.HasPrefix(n, "_") {
			continue
		}
		out = append(out, nosql.ExposureItem{Name: n})
	}
	return out, nil
}
