package redis

import (
	"context"
	"errors"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestSeedContainer_CreatesKeysAndACLUser(t *testing.T) {
	conn := &fakeConn{aclAvailable: true}
	a := newTestAdapter(conn)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err != nil {
		t.Fatal(err)
	}
	if a.runUser != "bas-dbsim-user-bas-dbsim-run1" || a.runPass == "" {
		t.Fatalf("expected a throwaway run credential to be set, got user=%q pass set=%v", a.runUser, a.runPass != "")
	}
	if len(conn.setCalls) != 2 {
		t.Fatalf("expected 2 seed keys set, got %v", conn.setCalls)
	}
	if len(conn.aclSetCalls) != 1 || conn.aclSetCalls[0] != "bas-dbsim-user-bas-dbsim-run1" {
		t.Fatalf("expected one ACL user created, got %v", conn.aclSetCalls)
	}
}

func TestSeedContainer_SkipsACLWhenUnavailable(t *testing.T) {
	conn := &fakeConn{aclAvailable: false}
	a := newTestAdapter(conn)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err != nil {
		t.Fatal(err)
	}
	if a.runUser != "" {
		t.Fatal("expected no throwaway ACL credential when ACL is unavailable")
	}
	if len(conn.aclSetCalls) != 0 {
		t.Fatalf("expected no ACLSetUser call when ACL is unavailable, got %v", conn.aclSetCalls)
	}
	if len(conn.setCalls) != 2 {
		t.Fatalf("expected the container to still be seeded with keys, got %v", conn.setCalls)
	}
}

func TestSeedContainer_FailsClosedWhenACLCreateFails(t *testing.T) {
	conn := &fakeConn{aclAvailable: true, aclSetErrs: []scriptedErr{{err: errors.New("disk full")}}}
	a := newTestAdapter(conn)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err == nil {
		t.Fatal("expected an error when ACL user creation fails")
	}
	if a.runUser != "" {
		t.Fatal("no run credential should be set when seeding failed")
	}
}

func TestCleanupContainer_RemovesAndVerifiesGone(t *testing.T) {
	conn := &fakeConn{aclAvailable: true, existsKeys: map[string]bool{
		"bas-dbsim-run1:seed1": true, "bas-dbsim-run1:seed2": true,
	}}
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

func TestCleanupContainer_ReportsResidualWhenKeysStillPresent(t *testing.T) {
	conn := &fakeConn{aclAvailable: true, existsKeys: map[string]bool{
		// Del is scripted to "succeed" but the key is still found present
		// afterward: the drop silently failed to take effect, a safety
		// incident, never a clean pass.
		"bas-dbsim-run1:seed1": true,
	}, delErr: nil}
	// Force Del to not actually remove existsKeys by overriding with a thin wrapper.
	conn2 := &fakeConnKeepsExisting{fakeConn: conn}
	a := newTestAdapter(conn)
	a.conn = conn2

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) == 0 {
		t.Fatalf("expected the still-present key reported residual, got removed=%v residual=%v", res.Removed, res.Residual)
	}
}

func TestCleanupContainer_ReportsResidualWhenACLUserStillPresent(t *testing.T) {
	conn := &fakeConn{aclAvailable: true, aclUsersList: []string{"bas-dbsim-user-bas-dbsim-run1"}}
	a := newTestAdapter(conn)
	a.runUser = "bas-dbsim-user-bas-dbsim-run1"

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range res.Residual {
		if r == "acl-user:bas-dbsim-user-bas-dbsim-run1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the still-present ACL user reported residual, got %v", res.Residual)
	}
}

// fakeConnKeepsExisting wraps fakeConn so Del "succeeds" without actually
// clearing existsKeys, simulating a drop that silently fails to take effect.
type fakeConnKeepsExisting struct{ *fakeConn }

func (f *fakeConnKeepsExisting) Del(_ context.Context, keys ...string) (int64, error) {
	f.fakeConn.delCalls = append(f.fakeConn.delCalls, keys)
	return int64(len(keys)), nil
}
