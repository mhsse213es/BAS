package hdfs

import (
	"context"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestSeedContainer_CreatesDirectory(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", "/webhdfs/v1"+containerPath("bas-dbsim-run1"), "MKDIRS", cannedResponse{status: 200, body: `{"boolean":true}`})
	a := newTestAdapter(ft)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err != nil {
		t.Fatal(err)
	}
}

func TestSeedContainer_FailsClosedWhenMkdirsReportsFailure(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", "/webhdfs/v1"+containerPath("bas-dbsim-run1"), "MKDIRS", cannedResponse{status: 200, body: `{"boolean":false}`})
	a := newTestAdapter(ft)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err == nil {
		t.Fatal("expected an error when the NameNode reports mkdirs failure")
	}
}

func TestSeedContainer_PropagatesHTTPError(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", "/webhdfs/v1"+containerPath("bas-dbsim-run1"), "MKDIRS", cannedResponse{status: 500, body: `{"RemoteException":{"exception":"IOException","message":"disk full"}}`})
	a := newTestAdapter(ft)

	if err := a.SeedContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"}); err == nil {
		t.Fatal("expected an error to propagate")
	}
}

func TestCleanupContainer_RemovesAndVerifiesGone(t *testing.T) {
	path := containerPath("bas-dbsim-run1")
	webPath := "/webhdfs/v1" + path
	ft := newFakeTransport()
	ft.on("DELETE", webPath, "DELETE", cannedResponse{status: 200, body: `{"boolean":true}`})
	ft.on("GET", webPath, "GETFILESTATUS", cannedResponse{status: 404, body: `{"RemoteException":{"exception":"FileNotFoundException","message":"gone"}}`})
	a := newTestAdapter(ft)

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 0 {
		t.Fatalf("expected no residual objects, got %v (err=%s)", res.Residual, res.Error)
	}
	if len(res.Removed) != 1 {
		t.Fatalf("expected 1 removed object, got %v", res.Removed)
	}
}

func TestCleanupContainer_ReportsResidualWhenStillPresent(t *testing.T) {
	path := containerPath("bas-dbsim-run1")
	webPath := "/webhdfs/v1" + path
	ft := newFakeTransport()
	ft.on("DELETE", webPath, "DELETE", cannedResponse{status: 200, body: `{"boolean":true}`})
	// The directory is still found present after DELETE reported success:
	// the drop silently failed to take effect, a safety incident, never a
	// clean pass.
	ft.on("GET", webPath, "GETFILESTATUS", cannedResponse{status: 200, body: `{"FileStatus":{"type":"DIRECTORY"}}`})
	a := newTestAdapter(ft)

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 1 {
		t.Fatalf("expected the still-present directory reported residual, got %v", res.Residual)
	}
}

func TestCleanupContainer_ReportsResidualWhenDeleteFails(t *testing.T) {
	path := containerPath("bas-dbsim-run1")
	webPath := "/webhdfs/v1" + path
	ft := newFakeTransport()
	ft.on("DELETE", webPath, "DELETE", cannedResponse{status: 500, body: `{"RemoteException":{"exception":"IOException","message":"namenode unavailable"}}`})
	a := newTestAdapter(ft)

	res, err := a.CleanupContainer(context.Background(), nosql.Container{Name: "bas-dbsim-run1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Residual) != 1 {
		t.Fatalf("expected a DELETE failure reported residual, got %v", res.Residual)
	}
}
