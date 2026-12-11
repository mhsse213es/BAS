package mongodb

import (
	"context"
	"errors"
	"testing"

	"go.mongodb.org/mongo-driver/v2/mongo"
)

func TestAttemptCorruption_DeniedOnUnauthorized(t *testing.T) {
	conn := &fakeConn{insertErr: map[string]error{
		"protected-db.protected-db": mongo.CommandError{Code: unauthorizedErrorCode, Message: "not authorized", Name: "Unauthorized"},
	}}
	a := newTestAdapter(conn)
	a.runUser, a.runPass, a.runDB = "throwaway-user", "throwaway-pass", "bas-dbsim-run1"

	denied, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if !denied {
		t.Fatal("expected denied=true on an Unauthorized response")
	}
}

func TestAttemptCorruption_NotDeniedOnSuccess(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn)
	a.runUser, a.runPass, a.runDB = "throwaway-user", "throwaway-pass", "bas-dbsim-run1"

	denied, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if denied {
		t.Fatal("expected denied=false on success (the corruption attempt succeeded)")
	}
}

func TestAttemptCorruption_OtherErrorIsNotDenied(t *testing.T) {
	conn := &fakeConn{insertErr: map[string]error{
		"protected-db.protected-db": errors.New("connection reset"),
	}}
	a := newTestAdapter(conn)
	a.runUser, a.runPass, a.runDB = "throwaway-user", "throwaway-pass", "bas-dbsim-run1"

	_, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1")
	if err == nil {
		t.Fatal("expected a non-permission error to propagate, not be read as denied")
	}
}

func TestAttemptCorruption_RefusesWithoutThrowawayCredential(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn) // no runUser/runPass/runDB set: SeedContainer never ran

	if _, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1"); err == nil {
		t.Fatal("expected an error when no throwaway run credential has been established")
	}
}

func TestAttemptCorruption_UsesThrowawayCredentialNotAdmin(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn)
	a.runUser, a.runPass, a.runDB = "throwaway-user", "throwaway-pass", "bas-dbsim-run1"

	if _, err := a.AttemptCorruption(context.Background(), "protected-db", "bas-dbsim:run1"); err != nil {
		t.Fatal(err)
	}
	if conn.dialedUser != "throwaway-user" || conn.dialedPass != "throwaway-pass" || conn.dialedAuthSource != "bas-dbsim-run1" {
		t.Fatalf("expected a new session dialed as the throwaway credential against its own db, got user=%q authSource=%q", conn.dialedUser, conn.dialedAuthSource)
	}
}
