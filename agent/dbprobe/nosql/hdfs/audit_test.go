package hdfs

import (
	"context"
	"errors"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestCollectAudit_AlwaysUnsupported(t *testing.T) {
	a := newTestAdapter(newFakeTransport())

	got, err := a.CollectAudit(context.Background(), "bas-dbsim:run1")
	if !errors.Is(err, nosql.ErrAuditUnsupported) {
		t.Fatalf("expected ErrAuditUnsupported, got %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no events, got %v", got)
	}
}
