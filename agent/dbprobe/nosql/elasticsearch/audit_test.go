package elasticsearch

import (
	"context"
	"errors"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestCollectAudit_UnconfiguredReturnsUnsupported(t *testing.T) {
	ft := newFakeTransport()
	a := newTestAdapter(ft) // auditIndex left unset

	got, err := a.CollectAudit(context.Background(), "bas-dbsim:run1")
	if !errors.Is(err, nosql.ErrAuditUnsupported) {
		t.Fatalf("expected ErrAuditUnsupported, got %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no events for an unconfigured audit source, got %v", got)
	}
	if len(ft.requests) != 0 {
		t.Fatalf("expected no request to be made when no audit index is configured, got %d", len(ft.requests))
	}
}

func TestCollectAudit_FindsMarkerInConfiguredIndex(t *testing.T) {
	ft := newFakeTransport()
	ft.on("GET", "/audit-2026/_search", 200, `{"hits":{"hits":[
		{"_source":{"message":"wrote doc with bas-dbsim:run1-CORRUPT","user.name":"throwaway-user","@timestamp":"2026-12-10T00:00:00Z"}}
	]}}`)
	a := newTestAdapter(ft)
	a.SetAuditIndex("audit-2026")

	got, err := a.CollectAudit(context.Background(), "bas-dbsim:run1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Principal != "throwaway-user" || got[0].Source != "audit-2026" {
		t.Fatalf("got %+v", got)
	}
}
