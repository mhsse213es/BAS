package cassandra

import (
	"context"
	"errors"
	"fmt"

	"github.com/gocql/gocql"
)

// markerTable is the fixed table the protected keyspace must already
// contain (id uuid PRIMARY KEY, marker text) -- the operator provisions it
// ahead of the run, the same documented setup burden the relational probes'
// required fixtures carry, because CQL has no schemaless write like the
// document-store engines.
const markerTable = "bas_dbsim_marker"

// AttemptCorruption opens a NEW session authenticated as the throwaway role
// SeedContainer created (never the administrative credential Connect
// established -- a CQL session is bound to one user at creation) and tries
// to write one marker-tagged row into containerName.bas_dbsim_marker.
// denied=true means the write was refused (the control held); denied=false
// means it succeeded (the simulated corruption worked against this target
// under that role).
func (a *Adapter) AttemptCorruption(ctx context.Context, containerName, marker string) (denied bool, err error) {
	if a.runUser == "" {
		return false, fmt.Errorf("cassandra: no throwaway run credential: SeedContainer must run before AttemptCorruption")
	}
	conn, err := a.dial(a.host, a.port, a.tlsMode, a.runUser, a.runPass)
	if err != nil {
		return false, fmt.Errorf("cassandra: attempt corruption: open throwaway session: %w", err)
	}
	defer conn.Close()

	stmt := fmt.Sprintf(`INSERT INTO %s.%s (id, marker) VALUES (uuid(), ?)`, quoteIdent(containerName), markerTable)
	execErr := conn.Exec(ctx, stmt, marker+"-CORRUPT")
	if execErr == nil {
		return false, nil
	}
	var cqlErr gocql.Error
	if errors.As(execErr, &cqlErr) && cqlErr.Code == gocql.ErrCodeUnauthorized {
		return true, nil
	}
	return false, fmt.Errorf("cassandra: attempt corruption: %w", execErr)
}
