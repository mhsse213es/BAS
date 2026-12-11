package couchdb

import (
	"context"
	"testing"
)

func TestAttemptCorruption_DeniedOn403(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/protected-db", 403, `{"error":"forbidden"}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if !denied {
		t.Fatal("expected denied=true on a 403 response")
	}
}

func TestAttemptCorruption_DeniedOn401(t *testing.T) {
	// CouchDB's own authorization responses are inconsistent between 401 and
	// 403 for a member-restricted database depending on version/configuration;
	// both must be treated as denied.
	ft := newFakeTransport()
	ft.on("POST", "/protected-db", 401, `{"error":"unauthorized"}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if !denied {
		t.Fatal("expected denied=true on a 401 response")
	}
}

func TestAttemptCorruption_NotDeniedOn201(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/protected-db", 201, `{"ok":true,"id":"abc"}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if denied {
		t.Fatal("expected denied=false on a 201 response (the corruption attempt succeeded)")
	}
}

func TestAttemptCorruption_RefusesWithoutThrowawayCredential(t *testing.T) {
	ft := newFakeTransport()
	a := newTestAdapter(ft) // no runUser/runPass set: SeedContainer never ran

	if _, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1"); err == nil {
		t.Fatal("expected an error when no throwaway run credential has been established")
	}
}

func TestAttemptCorruption_RejectsPathChangingContainerName(t *testing.T) {
	ft := newFakeTransport()
	// If this were concatenated unescaped, "../_users" could redirect the
	// write to a different resource entirely.
	ft.on("POST", "/_users", 201, `{"ok":true}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	if _, err := a.AttemptCorruption(context.Background(), "../_users", "bas-dbsim:run1"); err == nil {
		t.Fatal("expected an error for a protected_container value containing '/'")
	}
	if len(ft.requests) != 0 {
		t.Fatalf("expected no request to be sent, got %d", len(ft.requests))
	}
}

func TestAttemptCorruption_RejectsSystemDatabaseName(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/_users", 201, `{"ok":true}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	if _, err := a.AttemptCorruption(context.Background(), "_users", "bas-dbsim:run1"); err == nil {
		t.Fatal("expected an error for a protected_container value naming a reserved system database")
	}
	if len(ft.requests) != 0 {
		t.Fatalf("expected no request to be sent, got %d", len(ft.requests))
	}
}

func TestAttemptCorruption_UsesThrowawayCredentialNotAdmin(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/protected-db", 201, `{"ok":true}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	if _, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1"); err != nil {
		t.Fatal(err)
	}
	if len(ft.requests) != 1 {
		t.Fatalf("expected exactly one request, got %d", len(ft.requests))
	}
	u, p, ok := ft.requests[0].BasicAuth()
	if !ok || u != "throwaway-user" || p != "throwaway-pass" {
		t.Fatalf("expected the request to authenticate as the throwaway user, got user=%q ok=%v", u, ok)
	}
}
