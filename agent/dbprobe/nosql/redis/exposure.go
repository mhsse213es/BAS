package redis

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"audspect/agent/dbprobe/nosql"
)

const (
	scanBatchCount    = 200 // COUNT hint per SCAN call
	scanMaxIterations = 25  // bounded SCAN round-trips: never KEYS *
)

// identityNamespace is the prefix of identityKey, excluded from exposure
// listing as this module's own fixture, not something to report.
const identityNamespace = "audspect"

// EnumerateExposure buckets a bounded SCAN sample into key-namespace
// prefixes (the text before the first ':') rather than returning raw key
// names: unlike a database/collection/keyspace name on the other five
// engines, an individual Redis key name can itself embed an entity id, so
// bucketing keeps this at the same "structural metadata only" level the
// other adapters report. DBSize is reported as one aggregate item
// alongside the per-namespace breakdown.
func (a *Adapter) EnumerateExposure(ctx context.Context) ([]nosql.ExposureItem, error) {
	counts := map[string]int{}
	var cursor uint64
	for i := 0; i < scanMaxIterations; i++ {
		keys, next, err := a.conn.Scan(ctx, cursor, scanBatchCount)
		if err != nil {
			return nil, fmt.Errorf("redis: enumerate exposure: %w", err)
		}
		for _, k := range keys {
			ns := namespaceOf(k)
			if ns == identityNamespace {
				continue
			}
			counts[ns]++
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}

	out := make([]nosql.ExposureItem, 0, len(counts)+1)
	for name, count := range counts {
		out = append(out, nosql.ExposureItem{Name: name, Count: count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })

	size, err := a.conn.DBSize(ctx)
	if err != nil {
		return nil, fmt.Errorf("redis: enumerate exposure: dbsize: %w", err)
	}
	out = append([]nosql.ExposureItem{{Name: "(dbsize)", Count: int(size)}}, out...)
	return out, nil
}

func namespaceOf(key string) string {
	if i := strings.Index(key, ":"); i >= 0 {
		return key[:i]
	}
	return key
}
