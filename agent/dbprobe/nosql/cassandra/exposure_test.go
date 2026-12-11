package cassandra

import (
	"context"
	"reflect"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestEnumerateExposure_FiltersSystemKeyspaces(t *testing.T) {
	conn := &fakeConn{iterScripts: []scriptedRows{{
		match: "SELECT keyspace_name FROM system_schema.keyspaces",
		rows: [][]any{
			{"system"}, {"system_schema"}, {"system_auth"},
			{"app_orders"}, {"app_users"},
		},
	}}}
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

func TestEnumerateExposure_NeverReturnsTableContents(t *testing.T) {
	conn := &fakeConn{iterScripts: []scriptedRows{{
		match: "SELECT keyspace_name FROM system_schema.keyspaces",
		rows:  [][]any{{"app_orders"}},
	}}}
	a := newTestAdapter(conn)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "app_orders" {
		t.Fatalf("got %+v", got)
	}
}
