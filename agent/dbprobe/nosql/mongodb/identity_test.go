package mongodb

import (
	"context"
	"errors"
	"testing"
)

func TestIdentity_FirstCallSeedsAndReturnsMarker(t *testing.T) {
	conn := &fakeConn{}
	a := newTestAdapter(conn)

	got, err := a.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Fatal("expected a non-empty seeded identity value")
	}
}

func TestIdentity_LaterCallReturnsSameExistingMarker(t *testing.T) {
	conn := &fakeConn{identityExisting: "existing-marker-uuid"}
	a := newTestAdapter(conn)

	got, err := a.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != "existing-marker-uuid" {
		t.Fatalf("got %q, want the pre-existing marker value", got)
	}
}

func TestIdentity_PropagatesQueryError(t *testing.T) {
	conn := &fakeConn{identityErr: errors.New("connection reset")}
	a := newTestAdapter(conn)

	if _, err := a.Identity(context.Background()); err == nil {
		t.Fatal("expected an error to propagate")
	}
}
