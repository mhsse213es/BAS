package nosql

import (
	"context"
	"testing"
)

// fakeAdapter is a minimal Adapter for registry round-trip tests; it does
// not connect to anything.
type fakeAdapter struct{}

func (fakeAdapter) Connect(context.Context, ConnectionConfig) error { return nil }
func (fakeAdapter) Identity(context.Context) (string, error)        { return "fake-identity", nil }
func (fakeAdapter) EnumerateExposure(context.Context) ([]ExposureItem, error) {
	return nil, nil
}
func (fakeAdapter) SeedContainer(context.Context, Container) error { return nil }
func (fakeAdapter) AttemptCorruption(context.Context, string, string) (bool, error) {
	return true, nil
}
func (fakeAdapter) CollectAudit(context.Context, string) ([]AuditEvent, error) { return nil, nil }
func (fakeAdapter) CleanupContainer(context.Context, Container) (CleanupResult, error) {
	return CleanupResult{}, nil
}
func (fakeAdapter) Capabilities() Capabilities { return Capabilities{} }
func (fakeAdapter) Close() error               { return nil }

func TestNew_Unregistered(t *testing.T) {
	if _, ok := New("no-such-engine"); ok {
		t.Fatal("expected ok=false for an unregistered engine")
	}
}

func TestRegisterAndNew_RoundTrip(t *testing.T) {
	Register("fake-engine", func() Adapter { return fakeAdapter{} })
	defer func() {
		regMu.Lock()
		delete(registry, "fake-engine")
		regMu.Unlock()
	}()

	a, ok := New("fake-engine")
	if !ok {
		t.Fatal("expected ok=true for a registered engine")
	}
	id, err := a.Identity(context.Background())
	if err != nil || id != "fake-identity" {
		t.Fatalf("got (%q, %v), want (\"fake-identity\", nil)", id, err)
	}
}

func TestEngines_SortedAndIncludesRegistered(t *testing.T) {
	Register("zzz-engine", func() Adapter { return fakeAdapter{} })
	Register("aaa-engine", func() Adapter { return fakeAdapter{} })
	defer func() {
		regMu.Lock()
		delete(registry, "zzz-engine")
		delete(registry, "aaa-engine")
		regMu.Unlock()
	}()

	engines := Engines()
	foundAAA, foundZZZ := -1, -1
	for i, e := range engines {
		if e == "aaa-engine" {
			foundAAA = i
		}
		if e == "zzz-engine" {
			foundZZZ = i
		}
	}
	if foundAAA == -1 || foundZZZ == -1 || foundAAA >= foundZZZ {
		t.Fatalf("got %v, want aaa-engine before zzz-engine", engines)
	}
}
