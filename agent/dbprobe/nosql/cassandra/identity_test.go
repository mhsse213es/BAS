package cassandra

import (
	"context"
	"errors"
	"testing"

	"github.com/gocql/gocql"
)

func TestIdentity_ReturnsHostID(t *testing.T) {
	id := gocql.MustRandomUUID()
	conn := &fakeConn{scanOneResults: map[string][]any{
		"SELECT host_id FROM system.local": {id},
	}}
	a := newTestAdapter(conn)

	got, err := a.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != id.String() {
		t.Fatalf("got %q, want %q", got, id.String())
	}
}

func TestIdentity_RejectsZeroUUID(t *testing.T) {
	conn := &fakeConn{scanOneResults: map[string][]any{
		"SELECT host_id FROM system.local": {gocql.UUID{}},
	}}
	a := newTestAdapter(conn)

	if _, err := a.Identity(context.Background()); err == nil {
		t.Fatal("expected an error for a zero host_id")
	}
}

func TestIdentity_PropagatesQueryError(t *testing.T) {
	conn := &fakeConn{scanOneErr: map[string]error{
		"SELECT host_id FROM system.local": errors.New("connection reset"),
	}}
	a := newTestAdapter(conn)

	_, err := a.Identity(context.Background())
	if err == nil {
		t.Fatal("expected an error to propagate")
	}
}
