package hdfs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"audspect/agent/dbprobe/nosql"
)

// fixtureRoot namespaces every object this module creates (the identity
// marker and every throwaway container), kept apart from the registered
// scope's own content and excluded from exposure listing.
const fixtureRoot = "/audspect_dbsim"

const identityPath = fixtureRoot + "/.identity"

// throwawayUser is the pre-provisioned, least-privilege HDFS identity
// AttemptCorruption asserts. WebHDFS's simple security mode has no password
// to scope a credential with at request time the way the other five
// engines' ACL/role systems do: the only enforcement available is the
// NameNode's POSIX permission (or Ranger policy) check against an asserted
// user.name, so the throwaway identity itself must be provisioned ahead of
// time at the OS/cluster level with no elevated group membership - an
// operator setup requirement documented in the scenario YAML, the same
// category of burden as Cassandra's required bas_dbsim_marker table.
const throwawayUser = "bas-dbsim-throwaway"

func init() {
	nosql.Register("hdfs", func() nosql.Adapter { return &Adapter{} })
}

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
	a.user = cfg.User
	return nil
}

// Identity uses a self-seeded marker file rather than the JMX NameNodeInfo
// ClusterId field the plan's survey flagged as the natural candidate:
// that field's stability has not been confirmed against a real NameNode
// (docs/dbsim-nosql-madcat-plan.md §2 explicitly calls it unverified and
// names this exact fallback), and without a live cluster to check it
// against in this environment, claiming it as a verified identity source
// would be the opposite of this project's "never score a false pass on an
// unverified assumption" doctrine. The marker file is created on first use
// (CREATE without overwrite) and read back unchanged on every later call,
// on this run or any future one, the same pattern used for MongoDB/Redis.
func (a *Adapter) Identity(ctx context.Context) (string, error) {
	seed, err := randomUUID()
	if err != nil {
		return "", err
	}
	createErr := a.write(ctx, identityPath, a.user, url.Values{"op": {"CREATE"}, "overwrite": {"false"}}, []byte(seed))
	if createErr == nil {
		return seed, nil
	}
	var he *httpError
	if !errors.As(createErr, &he) || he.exception != "FileAlreadyExistsException" {
		return "", fmt.Errorf("hdfs: identity: %w", createErr)
	}
	existing, err := a.read(ctx, identityPath, a.user)
	if err != nil {
		return "", fmt.Errorf("hdfs: identity: read existing marker: %w", err)
	}
	if len(existing) == 0 {
		return "", fmt.Errorf("hdfs: identity marker file is empty")
	}
	return string(existing), nil
}

func (a *Adapter) Capabilities() nosql.Capabilities {
	return nosql.Capabilities{
		ProbeIDs:          []string{"nosql_enumerate_indices", "nosql_corrupt_attempt"},
		HasFineGrainedACL: true,
		Notes: []string{
			"Identity uses a self-seeded marker file, not the JMX NameNodeInfo ClusterId field: that field's stability is unverified against a real NameNode in this environment",
			"WebHDFS returns the same 403/AccessControlException response whether POSIX permission bits or a Ranger policy denied the request: this adapter cannot attribute which layer enforced it",
			"HDFS audit logging is shipped via log4j to a SIEM, not exposed over WebHDFS: audit evidence is structurally unsupported for this engine",
		},
	}
}

func (a *Adapter) Close() error { return nil }

func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("hdfs: generate identity marker: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" + hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:16]), nil
}
