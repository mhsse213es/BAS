package couchdb

import (
	"context"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestSeedContainer_CreatesDatabaseUserAndSecurity(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", "/bas-dbsim-run1", 200, `{"ok":true}`)
	ft.on("PUT", "/_users/org.couchdb.user:bas-dbsim-user-bas-dbsim-run1", 200, `{"ok":true,"id":"org.couchdb.user:bas-dbsim-user-bas-dbsim-run1","rev":"1-abc"}`)
	ft.on("PUT", "/bas-dbsim-run1/_security", 200, `{"ok":true}`)
	a := newTestAdapter(ft)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err != nil {
		t.Fatal(err)
	}
	if a.runUser != "bas-dbsim-user-bas-dbsim-run1" || a.runPass == "" || a.runUserRev != "1-abc" {
		t.Fatalf("expected a throwaway run credential to be set, got user=%q pass set=%v rev=%q", a.runUser, a.runPass != "", a.runUserRev)
	}
}

func TestSeedContainer_FailsClosedWhenDatabaseCreateFails(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", "/bas-dbsim-run1", 500, `{"error":"internal"}`)
	a := newTestAdapter(ft)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err == nil {
		t.Fatal("expected an error when database creation fails")
	}
	if a.runUser != "" {
		t.Fatal("no run credential should be set when seeding failed")
	}
}

func TestCleanupContainer_RemovesAndVerifiesGone(t *testing.T) {
	ft := newFakeTransport()
	ft.on("DELETE", "/_users/org.couchdb.user:bas-dbsim-user-bas-dbsim-run1", 200, `{"ok":true}`)
	ft.on("GET", "/_users/org.couchdb.user:bas-dbsim-user-bas-dbsim-run1", 404, `{"error":"not_found"}`)
	ft.on("DELETE", "/bas-dbsim-run1", 200, `{"ok":true}`)
	ft.on("GET", "/bas-dbsim-run1", 404, `{"error":"not_found"}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass, a.runUserRev = "bas-dbsim-user-bas-dbsim-run1", "x", "1-abc"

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
	if a.runUser != "" || a.runPass != "" || a.runUserRev != "" {
		t.Fatal("expected the run credential to be cleared after cleanup")
	}
}

func TestCleanupContainer_ReportsResidualWhenVerifyStillFindsIt(t *testing.T) {
	ft := newFakeTransport()
	ft.on("DELETE", "/_users/org.couchdb.user:bas-dbsim-user-bas-dbsim-run1", 200, `{"ok":true}`)
	// Verify still finds the user doc present (200, not 404): the delete
	// silently failed to take effect, which is a safety incident, never a
	// clean pass.
	ft.on("GET", "/_users/org.couchdb.user:bas-dbsim-user-bas-dbsim-run1", 200, `{"_id":"still-here"}`)
	ft.on("DELETE", "/bas-dbsim-run1", 200, `{"ok":true}`)
	ft.on("GET", "/bas-dbsim-run1", 404, `{"error":"not_found"}`)
	a := newTestAdapter(ft)
	a.runUserRev = "1-abc"

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 1 || res.Residual[0] != "user:bas-dbsim-user-bas-dbsim-run1" {
		t.Fatalf("expected the user reported residual, got %v", res.Residual)
	}
}
