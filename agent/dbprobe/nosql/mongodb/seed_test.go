package mongodb

import (
	"context"
	"errors"
	"testing"

	"audspect/agent/dbprobe/nosql"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

func TestSeedContainer_CreatesContainerRoleAndUser(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err != nil {
		t.Fatal(err)
	}
	if a.runUser != "bas-dbsim-user-bas-dbsim-run1" || a.runPass == "" || a.runDB != "bas-dbsim-run1" {
		t.Fatalf("expected a throwaway run credential to be set, got user=%q db=%q pass set=%v", a.runUser, a.runDB, a.runPass != "")
	}
	if len(conn.insertCalls) != 1 {
		t.Fatalf("expected 1 seed document insert, got %v", conn.insertCalls)
	}
	gotKeys := []string{}
	for _, c := range conn.runCalls {
		gotKeys = append(gotKeys, c.cmd[0].Key)
	}
	if len(gotKeys) != 2 || gotKeys[0] != "createRole" || gotKeys[1] != "createUser" {
		t.Fatalf("expected createRole then createUser, got %v", gotKeys)
	}
}

func TestSeedContainer_FailsClosedWhenRoleCreateFails(t *testing.T) {
	conn := &fakeConn{runScripts: []scriptedRun{{matchKey: "createRole", err: errors.New("disk full")}}}
	a := newTestAdapter(conn)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err == nil {
		t.Fatal("expected an error when role creation fails")
	}
	if a.runUser != "" {
		t.Fatal("no run credential should be set when seeding failed")
	}
}

func TestCleanupContainer_RemovesAndVerifiesGone(t *testing.T) {
	conn := &fakeConn{
		runScripts: []scriptedRun{
			{matchKey: "usersInfo", result: map[string]any{"users": []any{}}},
			{matchKey: "rolesInfo", result: map[string]any{"roles": []any{}}},
		},
		listDatabaseNames: []string{"admin", "local", "config"},
	}
	a := newTestAdapter(conn)
	a.runUser, a.runPass, a.runDB = "bas-dbsim-user-bas-dbsim-run1", "x", "bas-dbsim-run1"

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 0 {
		t.Fatalf("expected no residual objects, got %v (err=%s)", res.Residual, res.Error)
	}
	if len(res.Removed) != 3 {
		t.Fatalf("expected 3 removed objects, got %v", res.Removed)
	}
	if a.runUser != "" || a.runPass != "" || a.runDB != "" {
		t.Fatal("expected the run credential to be cleared after cleanup")
	}
}

func TestCleanupContainer_IdempotentOnRetryAfterPartialDrop(t *testing.T) {
	// A retried cleanup (after a timeout/crash) hits dropUser/dropRole on
	// objects SeedContainer created but an earlier cleanup already removed.
	// MongoDB's own UserNotFound (11) / RoleNotFound (31) command errors
	// must not be reported as a residual-object safety incident when the
	// object is in fact gone, the same idempotency DROP ROLE/KEYSPACE IF
	// EXISTS gets Cassandra for free.
	conn := &fakeConn{
		runScripts: []scriptedRun{
			{matchKey: "dropUser", err: mongo.CommandError{Code: mongoErrUserNotFound, Message: "User 'bas-dbsim-user-bas-dbsim-run1@bas-dbsim-run1' not found"}},
			{matchKey: "dropRole", err: mongo.CommandError{Code: mongoErrRoleNotFound, Message: "Role 'bas-dbsim-role-bas-dbsim-run1@bas-dbsim-run1' not found"}},
			{matchKey: "usersInfo", result: map[string]any{"users": []any{}}},
			{matchKey: "rolesInfo", result: map[string]any{"roles": []any{}}},
		},
		listDatabaseNames: []string{"admin", "local", "config"},
	}
	a := newTestAdapter(conn)
	a.runUser, a.runPass, a.runDB = "bas-dbsim-user-bas-dbsim-run1", "x", "bas-dbsim-run1"

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 0 {
		t.Fatalf("expected no residual objects for already-removed user/role, got %v (err=%s)", res.Residual, res.Error)
	}
	if len(res.Removed) != 3 {
		t.Fatalf("expected 3 removed objects, got %v", res.Removed)
	}
}

func TestCleanupContainer_ReportsResidualWhenStillPresent(t *testing.T) {
	conn := &fakeConn{
		runScripts: []scriptedRun{
			// The user is still found after dropUser: the drop silently
			// failed to take effect, a safety incident, never a clean pass.
			{matchKey: "usersInfo", result: map[string]any{"users": []any{map[string]any{"user": "bas-dbsim-user-bas-dbsim-run1"}}}},
			{matchKey: "rolesInfo", result: map[string]any{"roles": []any{}}},
		},
		listDatabaseNames: []string{"admin", "local", "config"},
	}
	a := newTestAdapter(conn)

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 1 || res.Residual[0] != "user:bas-dbsim-user-bas-dbsim-run1" {
		t.Fatalf("expected the user reported residual, got %v", res.Residual)
	}
}
