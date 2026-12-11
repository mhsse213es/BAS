package hdfs

import (
	"context"
	"testing"
)

const identityWebPath = "/webhdfs/v1" + identityPath

func TestIdentity_FirstCallCreatesAndReturnsMarker(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", identityWebPath, "CREATE",
		cannedResponse{status: 307, location: "http://dn.invalid:9864" + identityWebPath + "?op=CREATE"},
		cannedResponse{status: 201},
	)
	a := newTestAdapter(ft)

	got, err := a.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Fatal("expected a non-empty seeded identity value")
	}
}

func TestIdentity_LaterCallReadsExistingMarker(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", identityWebPath, "CREATE", cannedResponse{
		status: 403,
		body:   `{"RemoteException":{"exception":"FileAlreadyExistsException","message":"/audspect_dbsim/.identity already exists"}}`,
	})
	ft.on("GET", identityWebPath, "OPEN",
		cannedResponse{status: 307, location: "http://dn.invalid:9864" + identityWebPath + "?op=OPEN"},
		cannedResponse{status: 200, body: "existing-marker-uuid"},
	)
	a := newTestAdapter(ft)

	got, err := a.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != "existing-marker-uuid" {
		t.Fatalf("got %q, want the pre-existing marker value", got)
	}
}

func TestIdentity_PropagatesOtherCreateError(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", identityWebPath, "CREATE", cannedResponse{
		status: 500,
		body:   `{"RemoteException":{"exception":"IOException","message":"disk full"}}`,
	})
	a := newTestAdapter(ft)

	if _, err := a.Identity(context.Background()); err == nil {
		t.Fatal("expected a non-FileAlreadyExistsException error to propagate")
	}
}
