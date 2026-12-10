package cassandra

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
	"github.com/gocql/gocql"
)

func init() {
	nosql.Register("cassandra", func() nosql.Adapter { return &Adapter{dial: dialGocql} })
}

// Adapter is the Cassandra nosql.Adapter. Connect establishes the
// administrative session held in conn; AttemptCorruption opens its own,
// separate session as the throwaway role SeedContainer created, never
// reusing conn's privileged one (see session.go's dialGocql doc comment).
type Adapter struct {
	host, tlsMode    string
	port             int
	conn             cqlConn
	runUser, runPass string
	dial             func(host string, port int, tlsMode, user, pass string) (cqlConn, error)
}

func (a *Adapter) Connect(_ context.Context, cfg nosql.ConnectionConfig) error {
	a.host, a.port, a.tlsMode = cfg.Host, cfg.Port, cfg.TLSMode
	if a.dial == nil {
		a.dial = dialGocql
	}
	conn, err := a.dial(cfg.Host, cfg.Port, cfg.TLSMode, cfg.User, cfg.Password)
	if err != nil {
		return fmt.Errorf("cassandra: connect: %w", err)
	}
	a.conn = conn
	return nil
}

// Identity returns the node's host_id: stable, assigned once per node at
// first start (docs/dbsim-nosql-madcat-plan.md §2).
func (a *Adapter) Identity(ctx context.Context) (string, error) {
	var id gocql.UUID
	if err := a.conn.ScanOne(ctx, "SELECT host_id FROM system.local", &id); err != nil {
		return "", fmt.Errorf("cassandra: identity: %w", err)
	}
	if (id == gocql.UUID{}) {
		return "", fmt.Errorf("cassandra: host_id is not set on this target")
	}
	return id.String(), nil
}

// Capabilities reports what this adapter supports. HasFineGrainedACL is true
// because Cassandra's role/permission system gives a real least-privilege
// prevention signal. Audit evidence is structurally unsupported: Cassandra's
// full query logger writes to each node's own binary log, not a table
// readable over CQL, the same honest limitation the plan already accepts
// for Redis rather than a bug to fix later.
func (a *Adapter) Capabilities() nosql.Capabilities {
	return nosql.Capabilities{
		ProbeIDs:          []string{"nosql_enumerate_indices", "nosql_corrupt_attempt"},
		HasFineGrainedACL: true,
		Notes: []string{
			"Cassandra's full query logger writes to each node's own binary log, not a table readable over CQL: audit evidence is structurally unsupported for this engine",
		},
	}
}

func (a *Adapter) Close() error {
	if a.conn != nil {
		a.conn.Close()
	}
	return nil
}
