package cassandra

import (
	"context"
	"errors"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestSeedContainer_CreatesKeyspaceAndRole(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err != nil {
		t.Fatal(err)
	}
	if a.runUser != "bas-dbsim-user-bas-dbsim-run1" || a.runPass == "" {
		t.Fatalf("expected a throwaway run credential to be set, got user=%q pass set=%v", a.runUser, a.runPass != "")
	}
	if len(conn.execCalls) != 2 {
		t.Fatalf("expected 2 statements (keyspace, role), got %v", conn.execCalls)
	}
	// CREATE ROLE's password is embedded as a quoted CQL literal, not a '?'
	// bind marker: Cassandra's support for preparing DDL/role-management
	// statements has had version-dependent gaps, unlike a plain literal.
	if len(conn.execArgs[1]) != 0 {
		t.Fatalf("expected CREATE ROLE to use no bind args, got %v", conn.execArgs[1])
	}
	if a.runPass == "" || !containsStmt(conn.execCalls[1], "'"+a.runPass+"'") {
		t.Fatalf("expected the role statement to embed the password as a quoted literal, got %q", conn.execCalls[1])
	}
}

func TestQuoteLiteral_EscapesSingleQuotes(t *testing.T) {
	if got := quoteLiteral(`it's "fine"`); got != `'it''s "fine"'` {
		t.Fatalf("expected single quotes doubled, got %q", got)
	}
}

func TestSeedContainer_FailsClosedWhenKeyspaceCreateFails(t *testing.T) {
	conn := &fakeConn{execScripts: []scriptedExec{{match: "CREATE KEYSPACE", err: errors.New("disk full")}}}
	a := newTestAdapter(conn)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err == nil {
		t.Fatal("expected an error when keyspace creation fails")
	}
	if a.runUser != "" {
		t.Fatal("no run credential should be set when seeding failed")
	}
}

func TestCleanupContainer_RemovesAndVerifiesGone(t *testing.T) {
	conn := &fakeConn{
		iterScripts: []scriptedRows{
			{match: "SELECT role FROM system_auth.roles", rows: nil},
			{match: "SELECT keyspace_name FROM system_schema.keyspaces", rows: nil},
		},
	}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "bas-dbsim-user-bas-dbsim-run1", "x"

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 0 {
		t.Fatalf("expected no residual objects, got %v (err=%s)", res.Residual, res.Error)
	}
	if len(res.Removed) != 2 {
		t.Fatalf("expected 2 removed objects, got %v", res.Removed)
	}
	if a.runUser != "" || a.runPass != "" {
		t.Fatal("expected the run credential to be cleared after cleanup")
	}
}

func TestCleanupContainer_ReportsResidualWhenStillPresent(t *testing.T) {
	conn := &fakeConn{
		iterScripts: []scriptedRows{
			// The role is still found after DROP ROLE: the drop silently
			// failed to take effect, a safety incident, never a clean pass.
			{match: "SELECT role FROM system_auth.roles", rows: [][]any{{"bas-dbsim-user-bas-dbsim-run1"}}},
			{match: "SELECT keyspace_name FROM system_schema.keyspaces", rows: nil},
		},
	}
	a := newTestAdapter(conn)

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 1 || res.Residual[0] != "role:bas-dbsim-user-bas-dbsim-run1" {
		t.Fatalf("expected the role reported residual, got %v", res.Residual)
	}
}
