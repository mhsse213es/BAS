package hdfs

import (
	"context"
	"testing"
)

const protectedMarkerWebPath = "/webhdfs/v1/protected-container/bas-dbsim-marker"

func TestAttemptCorruption_DeniedOnAccessControlException(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", protectedMarkerWebPath, "CREATE", cannedResponse{
		status: 403,
		body:   `{"RemoteException":{"exception":"AccessControlException","message":"Permission denied"}}`,
	})
	a := newTestAdapter(ft)

	denied, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if !denied {
		t.Fatal("expected denied=true on an AccessControlException response")
	}
}

func TestAttemptCorruption_NotDeniedOnSuccess(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", protectedMarkerWebPath, "CREATE",
		cannedResponse{status: 307, location: "http://dn.invalid:9864" + protectedMarkerWebPath + "?op=CREATE"},
		cannedResponse{status: 201},
	)
	a := newTestAdapter(ft)

	denied, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if denied {
		t.Fatal("expected denied=false on success (the corruption attempt succeeded)")
	}
}

func TestAttemptCorruption_OtherErrorIsNotDenied(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", protectedMarkerWebPath, "CREATE", cannedResponse{
		status: 500,
		body:   `{"RemoteException":{"exception":"IOException","message":"namenode unavailable"}}`,
	})
	a := newTestAdapter(ft)

	_, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1")
	if err == nil {
		t.Fatal("expected a non-permission error to propagate, not be read as denied")
	}
}

func TestAttemptCorruption_AssertsThrowawayUserNotAdmin(t *testing.T) {
	ft := newFakeTransport()
	ft.on("PUT", protectedMarkerWebPath, "CREATE", cannedResponse{
		status: 403,
		body:   `{"RemoteException":{"exception":"AccessControlException","message":"Permission denied"}}`,
	})
	a := newTestAdapter(ft)

	if _, err := a.AttemptCorruption(context.Background(), "protected-container", "bas-dbsim:run1"); err != nil {
		t.Fatal(err)
	}
	if len(ft.requests) != 1 {
		t.Fatalf("expected exactly one request, got %d", len(ft.requests))
	}
	if got := ft.requests[0].URL.Query().Get("user.name"); got != throwawayUser {
		t.Fatalf("expected user.name=%q (never the admin user %q), got %q", throwawayUser, a.user, got)
	}
}
