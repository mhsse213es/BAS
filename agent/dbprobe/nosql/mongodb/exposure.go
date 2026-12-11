package mongodb

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

var systemDatabases = map[string]bool{"admin": true, "local": true, "config": true}

func (a *Adapter) EnumerateExposure(ctx context.Context) ([]nosql.ExposureItem, error) {
	names, err := a.conn.ListDatabaseNames(ctx)
	if err != nil {
		return nil, fmt.Errorf("mongodb: enumerate exposure: %w", err)
	}
	var out []nosql.ExposureItem
	for _, n := range names {
		if n == identityDB || systemDatabases[n] {
			continue
		}
		out = append(out, nosql.ExposureItem{Name: n})
	}
	return out, nil
}
