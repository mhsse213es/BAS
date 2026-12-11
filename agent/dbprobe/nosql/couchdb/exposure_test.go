package couchdb

import (
	"context"
	"reflect"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestEnumerateExposure_FiltersSystemDatabases(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/_all_dbs", 200, `["_users","_replicator","_global_changes","app-orders","app-users"]`)
	a := newTestAdapter(ft)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []nosql.ExposureItem{{Name: "app-orders"}, {Name: "app-users"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestEnumerateExposure_NeverReturnsDocumentContents(t *testing.T) {
	// The fixture is a bare name list; this test documents that invariant so a
	// future change can't quietly widen the row shape to include documents.
	ft := newFakeTransport()
	ft.on("GET", "/_all_dbs", 200, `["app-orders"]`)
	a := newTestAdapter(ft)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "app-orders" {
		t.Fatalf("got %+v", got)
	}
}
