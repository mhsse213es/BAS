package cassandra

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

// SeedContainer creates a throwaway keyspace (c.Name) plus a throwaway login
// role. The role is granted no permissions at all: Cassandra denies by
// default, so a bare CREATE ROLE is already least-privilege -- there is no
// per-resource GRANT to make here, unlike Elasticsearch/CouchDB's explicit
// scoping step. AttemptCorruption must authenticate as this role, never the
// administrative credential Connect established.
func (a *Adapter) SeedContainer(ctx context.Context, c nosql.Container) error {
	ks := quoteIdent(c.Name)
	create := fmt.Sprintf(`CREATE KEYSPACE %s WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}`, ks)
	if err := a.conn.Exec(ctx, create); err != nil {
		return fmt.Errorf("cassandra: seed: create keyspace %q: %w", c.Name, err)
	}

	pass, err := randomPassword()
	if err != nil {
		return err
	}
	user := userFor(c.Name)
	role := quoteIdent(user)
	createRole := fmt.Sprintf(`CREATE ROLE %s WITH PASSWORD = %s AND LOGIN = true`, role, quoteLiteral(pass))
	if err := a.conn.Exec(ctx, createRole); err != nil {
		return fmt.Errorf("cassandra: seed: create role %q: %w", user, err)
	}

	a.runUser, a.runPass = user, pass
	return nil
}

// CleanupContainer removes the throwaway role and keyspace created by
// SeedContainer, and verifies each is actually gone by re-querying the
// system tables (Cassandra has no DELETE-then-404 check like the HTTP
// adapters). A residual object is a safety incident and must never be
// reported as a clean teardown.
func (a *Adapter) CleanupContainer(ctx context.Context, c nosql.Container) (nosql.CleanupResult, error) {
	res := nosql.CleanupResult{}
	user := userFor(c.Name)

	if err := a.conn.Exec(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, quoteIdent(user))); err != nil {
		res.Residual = append(res.Residual, "role:"+user)
		res.Error = err.Error()
	} else if still, verr := a.roleExists(ctx, user); verr != nil {
		res.Residual = append(res.Residual, "role:"+user)
		res.Error = verr.Error()
	} else if still {
		res.Residual = append(res.Residual, "role:"+user)
	} else {
		res.Removed = append(res.Removed, "role:"+user)
	}

	if err := a.conn.Exec(ctx, fmt.Sprintf(`DROP KEYSPACE IF EXISTS %s`, quoteIdent(c.Name))); err != nil {
		res.Residual = append(res.Residual, "keyspace:"+c.Name)
		res.Error = err.Error()
	} else if still, verr := a.keyspaceExists(ctx, c.Name); verr != nil {
		res.Residual = append(res.Residual, "keyspace:"+c.Name)
		res.Error = verr.Error()
	} else if still {
		res.Residual = append(res.Residual, "keyspace:"+c.Name)
	} else {
		res.Removed = append(res.Removed, "keyspace:"+c.Name)
	}

	a.runUser, a.runPass = "", ""
	return res, nil
}

func (a *Adapter) roleExists(ctx context.Context, role string) (bool, error) {
	return a.nameExists(ctx, "SELECT role FROM system_auth.roles", role)
}

func (a *Adapter) keyspaceExists(ctx context.Context, ks string) (bool, error) {
	return a.nameExists(ctx, "SELECT keyspace_name FROM system_schema.keyspaces", ks)
}

func (a *Adapter) nameExists(ctx context.Context, stmt, want string) (bool, error) {
	iter := a.conn.Iter(ctx, stmt)
	var name string
	found := false
	for iter.Scan(&name) {
		if name == want {
			found = true
		}
	}
	if err := iter.Close(); err != nil {
		return false, err
	}
	return found, nil
}
