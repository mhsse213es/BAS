package elasticsearch

import (
	"context"
	"reflect"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestEnumerateExposure_FiltersSystemIndicesAndParsesCounts(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/_cat/indices", 200, `[
		{"index":".security-7","docs.count":"12"},
		{"index":"app-orders","docs.count":"4213"},
		{"index":"app-users","docs.count":"0"}
	]`)
	a := newTestAdapter(ft)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []nosql.ExposureItem{
		{Name: "app-orders", Count: 4213},
		{Name: "app-users", Count: 0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestEnumerateExposure_NeverReturnsDocumentContents(t *testing.T) {
	// The fixture has no field but index/docs.count; this test documents
	// that invariant so a future change can't quietly widen the row shape.
	ft := newFakeTransport()
	ft.on("GET", "/_cat/indices", 200, `[{"index":"app-orders","docs.count":"1"}]`)
	a := newTestAdapter(ft)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "app-orders" || got[0].Count != 1 {
		t.Fatalf("got %+v", got)
	}
}
