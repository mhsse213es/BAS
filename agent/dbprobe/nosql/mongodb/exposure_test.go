package mongodb

import (
	"context"
	"reflect"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestEnumerateExposure_FiltersSystemAndIdentityDatabases(t *testing.T) {
	conn := &fakeConn{listDatabaseNames: []string{
		"admin", "local", "config", identityDB, "app_orders", "app_users",
	}}
	a := newTestAdapter(conn)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []nosql.ExposureItem{{Name: "app_orders"}, {Name: "app_users"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestEnumerateExposure_PropagatesError(t *testing.T) {
	conn := &fakeConn{listDatabaseNamesErr: context.DeadlineExceeded}
	a := newTestAdapter(conn)

	if _, err := a.EnumerateExposure(context.Background()); err == nil {
		t.Fatal("expected an error to propagate")
	}
}
