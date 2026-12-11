package couchdb

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"audspect/agent/dbprobe/nosql"
)

func init() {
	nosql.Register("couchdb", func() nosql.Adapter { return &Adapter{} })
}

// Connect records the connection target; CouchDB has no persistent session,
// so every call reopens its own HTTP request.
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

// Identity returns the cluster-wide [couchdb] uuid config value (stable,
// operator-set at cluster setup; docs/dbsim-nosql-madcat-plan.md §2). It is
// read through the node-local config API, not GET /, which does not expose
// it.
func (a *Adapter) Identity(ctx context.Context) (string, error) {
	var id string
	if err := a.adminJSON(ctx, "GET", "/_node/_local/_config/couchdb/uuid", nil, &id); err != nil {
		return "", err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return "", fmt.Errorf("couchdb: [couchdb] uuid is not configured on this target")
	}
	return id, nil
}

// Capabilities reports what this adapter supports. HasFineGrainedACL is true
// because a database's _security member list gives a real least-privilege
// prevention signal (docs/dbsim-nosql-madcat-plan.md Phase 2).
func (a *Adapter) Capabilities() nosql.Capabilities {
	c := nosql.Capabilities{
		ProbeIDs:          []string{"nosql_enumerate_databases", "nosql_corrupt_attempt"},
		HasFineGrainedACL: true,
	}
	if a.auditLog != "" {
		c.AuditSources = []string{a.auditLog}
	} else {
		c.Notes = []string{"no audit log source configured for this target; audit status will report unsupported"}
	}
	return c
}

func (a *Adapter) Close() error { return nil }

// SetAuditLog configures the audit-log source CollectAudit reads (CouchDB
// has no built-in audit log; this names wherever the deployment ships its
// request log, e.g. an external log aggregator index). Optional; a target
// with none configured reports AuditUnsupported, never a false absence.
func (a *Adapter) SetAuditLog(source string) { a.auditLog = source }
