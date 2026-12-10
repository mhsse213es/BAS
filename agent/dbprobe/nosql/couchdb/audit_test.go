package couchdb

import (
	"context"
	"errors"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestCollectAudit_UnconfiguredReturnsUnsupported(t *testing.T) {
	ft := newFakeTransport()
	a := newTestAdapter(ft) // auditLog left unset

	got, err := a.CollectAudit(context.Background(), "bas-dbsim:run1")
	if !errors.Is(err, nosql.ErrAuditUnsupported) {
		t.Fatalf("expected ErrAuditUnsupported, got %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no events for an unconfigured audit source, got %v", got)
	}
	if len(ft.requests) != 0 {
		t.Fatalf("expected no request to be made when no audit log is configured, got %d", len(ft.requests))
	}
}

func TestCollectAudit_FindsMarkerInConfiguredLog(t *testing.T) {
	ft := newFakeTransport()
	ft.on("POST", "/audit-2026/_find", 200, `{"docs":[
		{"user":"throwaway-user","line":"wrote doc with bas-dbsim:run1-CORRUPT"}
	]}`)
	a := newTestAdapter(ft)
	a.SetAuditLog("audit-2026")

	got, err := a.CollectAudit(context.Background(), "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Principal != "throwaway-user" || got[0].Source != "audit-2026" {
		t.Fatalf("got %+v", got)
	}
}
