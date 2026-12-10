package elasticsearch

import (
	"context"
	"strings"
	"testing"
)

func TestIdentity_ReturnsClusterUUID(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/", 200, `{"cluster_uuid":"abc123","cluster_name":"lab"}`)
	a := newTestAdapter(ft)

	got, err := a.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != "abc123" {
		t.Fatalf("got %q, want %q", got, "abc123")
	}
}

func TestIdentity_RejectsNA(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/", 200, `{"cluster_uuid":"_na_"}`)
	a := newTestAdapter(ft)

	if _, err := a.Identity(context.Background()); err == nil {
		t.Fatal("expected an error for cluster_uuid _na_, got nil")
	}
}

func TestIdentity_RejectsEmpty(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/", 200, `{"cluster_uuid":""}`)
	a := newTestAdapter(ft)

	if _, err := a.Identity(context.Background()); err == nil {
		t.Fatal("expected an error for an empty cluster_uuid, got nil")
	}
}

func TestIdentity_PropagatesHTTPError(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/", 500, `{"error":"internal"}`)
	a := newTestAdapter(ft)

	_, err := a.Identity(context.Background())
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("got %v, want an error mentioning status 500", err)
	}
}
