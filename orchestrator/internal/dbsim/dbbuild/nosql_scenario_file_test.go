package dbbuild

import (
	"context"
	"os"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/audspect/bas/internal/dbsim"
	"github.com/audspect/bas/internal/scenario"
)

// TestNoSQLScenarioFile_ParsesAndBuilds loads the real, signed
// dbsim-nosql01-elasticsearch-corruption.yaml from disk (not a hand-built
// fixture) and proves it both passes structural validation and builds two
// dbprobe steps through the new nosql dispatch path.
func TestNoSQLScenarioFile_ParsesAndBuilds(t *testing.T) {
	data, err := os.ReadFile("../../../../scenarios/dbsim-nosql01-elasticsearch-corruption.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var sc scenario.Scenario
	if err := yaml.Unmarshal(data, &sc); err != nil {
		t.Fatal(err)
	}
	if err := sc.ValidateDBProbeSteps(); err != nil {
		t.Fatalf("ValidateDBProbeSteps: %v", err)
	}
	if len(sc.Steps) != 2 {
		t.Fatalf("got %d steps, want 2", len(sc.Steps))
	}

	for i := range sc.Steps {
		sc.Steps[i].DBTarget = "es-lab-1"
	}
	opt := Options{
		Resolver: dbsim.NewMemoryResolver(esLabTarget()), RunExpiry: fixedNow.Add(time.Hour),
		Now: func() time.Time { return fixedNow }, MutationApproved: true,
	}
	steps, err := BuildSteps(context.Background(), &sc, opt)
	if err != nil {
		t.Fatalf("BuildSteps: %v", err)
	}
	if len(steps) != 2 {
		t.Fatalf("got %d built steps, want 2", len(steps))
	}
	if steps[0].Command != "nosql_enumerate_indices" || steps[1].Command != "nosql_corrupt_attempt" {
		t.Fatalf("got commands %q, %q", steps[0].Command, steps[1].Command)
	}
}
