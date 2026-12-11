package cassandra

import (
	"context"
	"errors"
	"testing"

	"github.com/gocql/gocql"
)

func TestAttemptCorruption_DeniedOnUnauthorized(t *testing.T) {
	conn := &fakeConn{execScripts: []scriptedExec{
		{match: "INSERT INTO", err: gocql.Error{Code: gocql.ErrCodeUnauthorized, Message: "User has no permission"}},
	}}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-ks", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if !denied {
		t.Fatal("expected denied=true on an ErrCodeUnauthorized response")
	}
}

func TestAttemptCorruption_NotDeniedOnSuccess(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	denied, err := a.AttemptCorruption(context.Background(), "protected-ks", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if denied {
		t.Fatal("expected denied=false on success (the corruption attempt succeeded)")
	}
}

func TestAttemptCorruption_OtherErrorIsNotDenied(t *testing.T) {
	conn := &fakeConn{execScripts: []scriptedExec{
		{match: "INSERT INTO", err: errors.New("connection reset")},
	}}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	_, err := a.AttemptCorruption(context.Background(), "protected-ks", "bas-dbsim:run1")
	if err == nil {
		t.Fatal("expected a non-permission error to propagate, not be read as denied")
	}
}

func TestAttemptCorruption_RefusesWithoutThrowawayCredential(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn) // no runUser/runPass set: SeedContainer never ran

	if _, err := a.AttemptCorruption(context.Background(), "protected-ks", "bas-dbsim:run1"); err == nil {
		t.Fatal("expected an error when no throwaway run credential has been established")
	}
}

func TestAttemptCorruption_UsesThrowawayCredentialNotAdmin(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn)
	a.runUser, a.runPass = "throwaway-user", "throwaway-pass"

	if _, err := a.AttemptCorruption(context.Background(), "protected-ks", "bas-dbsim:run1"); err != nil {
		t.Fatal(err)
	}
	if conn.dialedUser != "throwaway-user" || conn.dialedPass != "throwaway-pass" {
		t.Fatalf("expected a new session dialed as the throwaway credential, got user=%q", conn.dialedUser)
	}
}
