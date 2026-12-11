package couchdb

import (
	"context"
	"strings"
	"testing"
)

func TestIdentity_ReturnsConfiguredUUID(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/_node/_local/_config/couchdb/uuid", 200, `"abc123"`)
	a := newTestAdapter(ft)

	got, err := a.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != "abc123" {
		t.Fatalf("got %q, want %q", got, "abc123")
	}
}

func TestIdentity_RejectsEmpty(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/_node/_local/_config/couchdb/uuid", 200, `""`)
	a := newTestAdapter(ft)

	if _, err := a.Identity(context.Background()); err == nil {
		t.Fatal("expected an error for an empty uuid, got nil")
	}
}

func TestIdentity_PropagatesHTTPError(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/_node/_local/_config/couchdb/uuid", 500, `{"error":"internal"}`)
	a := newTestAdapter(ft)

	_, err := a.Identity(context.Background())
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("got %v, want an error mentioning status 500", err)
	}
}
