package elasticsearch

import (
	"context"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestSeedContainer_CreatesIndexRoleAndUser(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", "/bas-dbsim-run1", 200, `{"acknowledged":true}`)
	ft.on("PUT", "/_security/role/bas-dbsim-role-bas-dbsim-run1", 200, `{"role":{"created":true}}`)
	ft.on("PUT", "/_security/user/bas-dbsim-user-bas-dbsim-run1", 200, `{"created":true}`)
	a := newTestAdapter(ft)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err != nil {
		t.Fatal(err)
	}
	if a.runUser != "bas-dbsim-user-bas-dbsim-run1" || a.runPass == "" {
		t.Fatalf("expected a throwaway run credential to be set, got user=%q pass set=%v", a.runUser, a.runPass != "")
	}
}

func TestSeedContainer_FailsClosedWhenIndexCreateFails(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", "/bas-dbsim-run1", 500, `{"error":"disk full"}`)
	a := newTestAdapter(ft)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err == nil {
		t.Fatal("expected an error when index creation fails")
	}
	if a.runUser != "" {
		t.Fatal("no run credential should be set when seeding failed")
	}
}

func TestCleanupContainer_RemovesAndVerifiesGone(t *testing.T) {
	ft := newFakeTransport()
	ft.on("DELETE", "/_security/user/bas-dbsim-user-bas-dbsim-run1", 200, `{"found":true}`)
	ft.on("GET", "/_security/user/bas-dbsim-user-bas-dbsim-run1", 404, `{}`)
	ft.on("DELETE", "/_security/role/bas-dbsim-role-bas-dbsim-run1", 200, `{"found":true}`)
	ft.on("GET", "/_security/role/bas-dbsim-role-bas-dbsim-run1", 404, `{}`)
	ft.on("DELETE", "/bas-dbsim-run1", 200, `{"acknowledged":true}`)
	ft.on("HEAD", "/bas-dbsim-run1", 404, ``)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "bas-dbsim-user-bas-dbsim-run1", "x"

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
	if a.runUser != "" || a.runPass != "" {
		t.Fatal("expected the run credential to be cleared after cleanup")
	}
}

func TestCleanupContainer_ReportsResidualWhenVerifyStillFindsIt(t *testing.T) {
	ft := newFakeTransport()
	ft.on("DELETE", "/_security/user/bas-dbsim-user-bas-dbsim-run1", 200, `{"found":true}`)
	// Verify still finds the user present (200, not 404): the delete silently
	// failed to take effect, which is a safety incident, never a clean pass.
	ft.on("GET", "/_security/user/bas-dbsim-user-bas-dbsim-run1", 200, `{"username":"still-here"}`)
	ft.on("DELETE", "/_security/role/bas-dbsim-role-bas-dbsim-run1", 200, `{"found":true}`)
	ft.on("GET", "/_security/role/bas-dbsim-role-bas-dbsim-run1", 404, `{}`)
	ft.on("DELETE", "/bas-dbsim-run1", 200, `{"acknowledged":true}`)
	ft.on("HEAD", "/bas-dbsim-run1", 404, ``)
	a := newTestAdapter(ft)

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 1 || res.Residual[0] != "user:bas-dbsim-user-bas-dbsim-run1" {
		t.Fatalf("expected the user reported residual, got %v", res.Residual)
	}
}
