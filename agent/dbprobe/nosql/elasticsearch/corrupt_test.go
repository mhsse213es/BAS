package elasticsearch

import (
	"context"
	"testing"
)

func TestAttemptCorruption_DeniedOn403(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/protected-index/_doc", 403, `{"error":"security_exception"}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-index", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if !denied {
		t.Fatal("expected denied=true on a 403 response")
	}
}

func TestAttemptCorruption_NotDeniedOn201(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/protected-index/_doc", 201, `{"_id":"abc","result":"created"}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-index", "bas-dbsim:run1")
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

	if _, err := a.AttemptCorruption(context.Background(), "protected-index", "bas-dbsim:run1"); err == nil {
		t.Fatal("expected an error when no throwaway run credential has been established")
	}
}

func TestAttemptCorruption_UsesThrowawayCredentialNotAdmin(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/protected-index/_doc", 201, `{"result":"created"}`)
	a := newTestAdapter(ft)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	if _, err := a.AttemptCorruption(context.Background(), "protected-index", "bas-dbsim:run1"); err != nil {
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
