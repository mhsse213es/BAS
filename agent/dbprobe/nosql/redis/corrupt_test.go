package redis

import (
	"context"
	"errors"
	"testing"
)

func TestAttemptCorruption_DeniedOnNoperm(t *testing.T) {
	conn := &fakeConn{aclAvailable: true, setErrs: map[string]error{
		"protected-container:bas-dbsim-marker": nopermError("this user has no permissions to access one of the keys used as arguments"),
	}}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if !denied {
		t.Fatal("expected denied=true on a NOPERM response")
	}
}

func TestAttemptCorruption_NotDeniedOnSuccess(t *testing.T) {
	conn := &fakeConn{aclAvailable: true}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if denied {
		t.Fatal("expected denied=false on success (the corruption attempt succeeded)")
	}
}

func TestAttemptCorruption_OtherErrorIsNotDenied(t *testing.T) {
	conn := &fakeConn{aclAvailable: true, setErrs: map[string]error{
		"protected-container:bas-dbsim-marker": errors.New("connection reset"),
	}}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	_, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1")
	if err == nil {
		t.Fatal("expected a non-permission error to propagate, not be read as denied")
	}
}

func TestAttemptCorruption_RefusesWithoutThrowawayCredential(t *testing.T) {
	conn := &fakeConn{aclAvailable: true}
	a := newTestAdapter(conn) // no runUser/runPass set: SeedContainer never ran

	if _, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1"); err == nil {
		t.Fatal("expected an error when no throwaway run credential has been established")
	}
}

func TestAttemptCorruption_RefusesWhenACLUnavailable(t *testing.T) {
	conn := &fakeConn{aclAvailable: false}
	a := newTestAdapter(conn)

	_, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1")
	if err == nil {
		t.Fatal("expected an error when ACL is unavailable: prevention is unverifiable, never inferred as a pass")
	}
}

func TestAttemptCorruption_UsesThrowawayCredentialNotAdmin(t *testing.T) {
	conn := &fakeConn{aclAvailable: true}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	if _, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1"); err != nil {
		t.Fatal(err)
	}
	if conn.dialedUser != "throwaway-user" || conn.dialedPass != "throwaway-pass" {
		t.Fatalf("expected a new session dialed as the throwaway credential, got user=%q", conn.dialedUser)
	}
}
