package nosql

import (
	"reflect"
	"sort"
	"testing"
)

func TestLookupProbeEntry_Unregistered(t *testing.T) {
	if _, ok := LookupProbeEntry("does-not-exist"); ok {
		t.Fatal("expected ok=false for an unregistered probe id")
	}
}

func TestLookupProbeEntry_RoundTrip(t *testing.T) {
	entry := ProbeRegistryEntry{
		ID:          "fake_probe",
		Class:       ClassBoundedSynthetic,
		Engines:     []string{"fake-engine"},
		ParamSchema: map[string]string{},
	}
	probeRegistry["fake_probe"] = entry
	defer delete(probeRegistry, "fake_probe")

	got, ok := LookupProbeEntry("fake_probe")
	if !ok {
		t.Fatal("expected ok=true for a registered probe id")
	}
	if !reflect.DeepEqual(got, entry) {
		t.Fatalf("got %+v, want %+v", got, entry)
	}
}

func TestProbeIDs_SortedAndIncludesRegistered(t *testing.T) {
	probeRegistry["zzz_probe"] = ProbeRegistryEntry{ID: "zzz_probe", Engines: []string{"fake-engine"}}
	probeRegistry["aaa_probe"] = ProbeRegistryEntry{ID: "aaa_probe", Engines: []string{"fake-engine"}}
	defer delete(probeRegistry, "zzz_probe")
	defer delete(probeRegistry, "aaa_probe")

	ids := ProbeIDs()
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("got %v, want a sorted list", ids)
	}
	foundAAA, foundZZZ := false, false
	for _, id := range ids {
		foundAAA = foundAAA || id == "aaa_probe"
		foundZZZ = foundZZZ || id == "zzz_probe"
	}
	if !foundAAA || !foundZZZ {
		t.Fatalf("got %v, want it to include aaa_probe and zzz_probe", ids)
	}
}

func TestEngines_DistinctSortedAndIncludesRegistered(t *testing.T) {
	probeRegistry["p1"] = ProbeRegistryEntry{ID: "p1", Engines: []string{"zeta-engine", "alpha-engine"}}
	probeRegistry["p2"] = ProbeRegistryEntry{ID: "p2", Engines: []string{"alpha-engine"}}
	defer delete(probeRegistry, "p1")
	defer delete(probeRegistry, "p2")

	got := Engines()
	if !sort.StringsAreSorted(got) {
		t.Fatalf("got %v, want a sorted list", got)
	}
	seen := map[string]int{}
	for _, e := range got {
		seen[e]++
	}
	if seen["alpha-engine"] != 1 || seen["zeta-engine"] != 1 {
		t.Fatalf("got %v, want alpha-engine and zeta-engine exactly once each", got)
	}
}
