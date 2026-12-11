package elasticsearch

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"audspect/agent/dbprobe/nosql"
)

func init() {
	nosql.Register("elasticsearch", func() nosql.Adapter { return &Adapter{} })
}

// Connect records the connection target; Elasticsearch has no persistent
// session, so every call reopens its own HTTP request.
func (a *Adapter) Connect(_ context.Context, cfg nosql.ConnectionConfig) error {
	scheme := "https"
	switch cfg.TLSMode {
	case "disable":
		scheme = "http"
	case "insecure-skip-verify":
		tlsCfg, err := nosql.TLSConfig(cfg.TLSMode)
		if err != nil {
			return err
		}
		a.transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	a.baseURL = fmt.Sprintf("%s://%s:%d", scheme, cfg.Host, cfg.Port)
	a.user, a.password = cfg.User, cfg.Password
	return nil
}

// identityNA is what Elasticsearch reports for cluster_uuid before a cluster
// has formed its own identity (e.g. a brand-new single node before its first
// write); it must never be accepted as a stable identity.
const identityNA = "_na_"

// Identity returns the cluster-wide cluster_uuid (stable for the cluster's
// life; the spec's "never trust on first use" comparison target).
func (a *Adapter) Identity(ctx context.Context) (string, error) {
	var body struct {
		ClusterUUID string `json:"cluster_uuid"`
	}
	if err := a.adminJSON(ctx, "GET", "/", nil, &body); err != nil {
		return "", err
	}
	id := strings.TrimSpace(body.ClusterUUID)
	if id == "" || id == identityNA {
		return "", fmt.Errorf("elasticsearch: cluster_uuid not yet assigned (reported %q)", body.ClusterUUID)
	}
	return id, nil
}

// Capabilities reports what this adapter supports. AuditSources is empty
// unless an audit index pattern has been configured (SetAuditIndex);
// HasFineGrainedACL is true because Elasticsearch security roles give a real
// least-privilege prevention signal.
func (a *Adapter) Capabilities() nosql.Capabilities {
	c := nosql.Capabilities{
		ProbeIDs:          []string{"nosql_enumerate_indices", "nosql_corrupt_attempt"},
		HasFineGrainedACL: true,
	}
	if a.auditIndex != "" {
		c.AuditSources = []string{a.auditIndex}
	} else {
		c.Notes = []string{"no audit index configured for this target; audit status will report unsupported"}
	}
	return c
}

func (a *Adapter) Close() error { return nil }

// SetAuditIndex configures the audit-log index pattern CollectAudit reads
// (e.g. an ILM'd "audit-*" alias). Optional; a target with none configured
// reports AuditUnsupported, never a false absence.
func (a *Adapter) SetAuditIndex(pattern string) { a.auditIndex = pattern }
