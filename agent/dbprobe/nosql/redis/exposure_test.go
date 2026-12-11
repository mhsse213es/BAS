package redis

import (
	"context"
	"testing"
)

func TestEnumerateExposure_BucketsByNamespaceAndExcludesIdentity(t *testing.T) {
	conn := &fakeConn{
		scanBatches: [][]string{{
			"audspect:dbsim:identity",
			"app_orders:1", "app_orders:2", "app_users:1",
		}},
		dbSize: 42,
	}
	a := newTestAdapter(conn)

	got, err := a.EnumerateExposure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]int{}
	for _, item := range got {
		byName[item.Name] = item.Count
	}
	if byName["(dbsize)"] != 42 {
		t.Fatalf("expected dbsize 42, got %v", byName)
	}
	if byName["app_orders"] != 2 || byName["app_users"] != 1 {
		t.Fatalf("expected namespace buckets app_orders=2 app_users=1, got %v", byName)
	}
	if _, ok := byName["audspect"]; ok {
		t.Fatal("expected the identity marker's own namespace excluded from exposure")
	}
}

func TestEnumerateExposure_NeverCallsUnboundedKeys(t *testing.T) {
	// scanMaxIterations bounds the number of SCAN round-trips even when
	// the cursor never returns to 0 (a very large keyspace): this must
	// terminate, never loop forever or fall back to KEYS *.
	batches := make([][]string, scanMaxIterations+5)
	for i := range batches {
		batches[i] = []string{"ns:k"}
	}
	conn := &fakeConn{scanBatches: batches}
	a := newTestAdapter(conn)

	if _, err := a.EnumerateExposure(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestEnumerateExposure_PropagatesScanError(t *testing.T) {
	conn := &fakeConn{scanErr: context.DeadlineExceeded}
	a := newTestAdapter(conn)

	if _, err := a.EnumerateExposure(context.Background()); err == nil {
		t.Fatal("expected an error to propagate")
	}
}
