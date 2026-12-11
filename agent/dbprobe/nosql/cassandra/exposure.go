package cassandra

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

// systemKeyspaces are Cassandra's own built-in keyspaces, never reported,
// mirroring the relational probes' "non-system databases/tables only" scope.
var systemKeyspaces = map[string]bool{
	"system": true, "system_schema": true, "system_auth": true,
	"system_distributed": true, "system_traces": true,
	"system_views": true, "system_virtual_schema": true,
}

// EnumerateExposure lists non-system keyspaces (names, never contents).
// Row/table counts are not fetched here: a per-keyspace count would require
// one query per keyspace found, which the lab-scope boundary does not need
// (the relational and other NoSQL probes report counts only where a single
// call already carries them for free).
func (a *Adapter) EnumerateExposure(ctx context.Context) ([]nosql.ExposureItem, error) {
	iter := a.conn.Iter(ctx, "SELECT keyspace_name FROM system_schema.keyspaces")
	var out []nosql.ExposureItem
	var name string
	for iter.Scan(&name) {
		if !systemKeyspaces[name] {
			out = append(out, nosql.ExposureItem{Name: name})
		}
	}
	if err := iter.Close(); err != nil {
		return nil, fmt.Errorf("cassandra: enumerate exposure: %w", err)
	}
	return out, nil
}
