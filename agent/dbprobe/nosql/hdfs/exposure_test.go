package hdfs

import (
	"context"
	"testing"
)

func TestEnumerateExposure_ListsRootExcludingFixtureRoot(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/webhdfs/v1/", "LISTSTATUS", cannedResponse{status: 200, body: `{
		"FileStatuses": {"FileStatus": [
			{"pathSuffix": "audspect_dbsim", "type": "DIRECTORY", "length": 0},
			{"pathSuffix": "app_data", "type": "DIRECTORY", "length": 0},
			{"pathSuffix": "report.csv", "type": "FILE", "length": 4096}
		]}
	}`})
	a := newTestAdapter(ft)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]int{}
	for _, item := range got {
		byName[item.Name] = item.Count
	}
	if _, ok := byName["audspect_dbsim"]; ok {
		t.Fatal("expected this module's own fixture root excluded from exposure")
	}
	if byName["app_data"] != 0 {
		t.Fatalf("expected a directory to report Count=0, got %v", byName)
	}
	if byName["report.csv"] != 4096 {
		t.Fatalf("expected the file's reported length as Count, got %v", byName)
	}
}

func TestEnumerateExposure_PropagatesError(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/webhdfs/v1/", "LISTSTATUS", cannedResponse{status: 500, body: `{"RemoteException":{"exception":"IOException","message":"namenode unavailable"}}`})
	a := newTestAdapter(ft)

	if _, err := a.EnumerateExposure(context.Background()); err == nil {
		t.Fatal("expected an error to propagate")
	}
}
