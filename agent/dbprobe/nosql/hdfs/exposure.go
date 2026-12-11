package hdfs

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"audspect/agent/dbprobe/nosql"
)

type fileStatus struct {
	PathSuffix string `json:"pathSuffix"`
	Type       string `json:"type"` // "FILE" or "DIRECTORY"
	Length     int64  `json:"length"`
}

type listStatusResponse struct {
	FileStatuses struct {
		FileStatus []fileStatus `json:"FileStatus"`
	} `json:"FileStatuses"`
}

// EnumerateExposure lists the registered root's immediate children only
// (LISTSTATUS is non-recursive by construction, so this is already a
// single bounded call, never a crawl). A file's reported length is bounded,
// already-aggregated metadata WebHDFS returns for free in the same call
// (the direct HDFS analogue of Elasticsearch's docs.count), never its
// content; a directory's Count is 0 since listing its children would need
// another call per directory. This module's own fixtureRoot is excluded.
func (a *Adapter) EnumerateExposure(ctx context.Context) ([]nosql.ExposureItem, error) {
	var resp listStatusResponse
	if err := a.request(ctx, "GET", "/", a.user, url.Values{"op": {"LISTSTATUS"}}, &resp); err != nil {
		return nil, fmt.Errorf("hdfs: enumerate exposure: %w", err)
	}
	out := make([]nosql.ExposureItem, 0, len(resp.FileStatuses.FileStatus))
	for _, fs := range resp.FileStatuses.FileStatus {
		if strings.TrimPrefix(fixtureRoot, "/") == fs.PathSuffix {
			continue
		}
		count := 0
		if fs.Type == "FILE" {
			count = int(fs.Length)
		}
		out = append(out, nosql.ExposureItem{Name: fs.PathSuffix, Count: count})
	}
	return out, nil
}
