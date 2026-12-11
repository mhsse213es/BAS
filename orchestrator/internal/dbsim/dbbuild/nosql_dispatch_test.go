package dbbuild

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/audspect/bas/internal/dbsim"
	"github.com/audspect/bas/internal/scenario"
)

func esLabTarget() dbsim.Target {
	return dbsim.Target{
		ID: "es-lab-1", Engine: "elasticsearch", Host: "es1.lab", Port: 9200,
		CredentialRef: "dbcred:es-lab", Mode: dbsim.ModeLab,
		ExpectedIdentity: "cluster-uuid-abc", LabConfirmed: true, AgentID: "0123456789abcdef",
	}
}

func esScenario(steps ...scenario.Step) *scenario.Scenario {
	return &scenario.Scenario{ID: "dbsim-nosql-t", Name: "t", ProductLine: "dbsim", Steps: steps}
}

// TestBuild_NoSQLDiscoveryStep proves a scenario naming a NoSQL-only probe id
// (unknown to the relational dbsim registry) now resolves through the nosql
// registry instead of failing "unknown probe" — the gap found and fixed in
// this change.
func TestBuild_NoSQLDiscoveryStep(t *testing.T) {
	sc := esScenario(scenario.Step{
		Name: "discover", TechniqueID: "T1213", Executor: "dbprobe",
		DBTarget: "es-lab-1", DBProbe: "nosql_enumerate_indices",
	})
	opt := Options{
		Resolver: dbsim.NewMemoryResolver(esLabTarget()), RunExpiry: fixedNow.Add(time.Hour),
		Now: func() time.Time { return fixedNow }, MutationApproved: true,
	}
	steps, err := BuildSteps(context.Background(), sc, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 1 {
		t.Fatalf("steps = %d", len(steps))
	}
	st := steps[0]
	if st.Command != "nosql_enumerate_indices" {
		t.Errorf("Command = %q", st.Command)
	}
	if st.ActionKey != "dbprobe_read_only" {
		t.Errorf("ActionKey = %q, want dbprobe_read_only", st.ActionKey)
	}
	if st.ExecutionClass != scenario.ClassNonDestructive {
		t.Errorf("ExecutionClass = %q, want non-destructive", st.ExecutionClass)
	}
	var spec dbsim.DBProbeSpec
	if err := json.Unmarshal(st.DBProbe, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Engine != "elasticsearch" || spec.ProbeID != "nosql_enumerate_indices" || spec.Host != "es1.lab" {
		t.Errorf("spec = %+v", spec)
	}
}

// TestBuild_NoSQLCorruptionAttemptStep proves the bounded_synthetic NoSQL
// probe builds, is authorized through nosql.Authorize (lab + mutation
// approval), carries the container kind in FixtureID, and resolves to the
// potentially-destructive execution class.
func TestBuild_NoSQLCorruptionAttemptStep(t *testing.T) {
	sc := esScenario(scenario.Step{
		Name: "corrupt", TechniqueID: "T1565.001", Executor: "dbprobe",
		DBTarget: "es-lab-1", DBProbe: "nosql_corrupt_attempt", DBFixture: "container",
		DBParams: map[string]string{"protected_container": "app-orders"},
	})
	opt := Options{
		Resolver: dbsim.NewMemoryResolver(esLabTarget()), RunExpiry: fixedNow.Add(time.Hour),
		Now: func() time.Time { return fixedNow }, MutationApproved: true,
	}
	steps, err := BuildSteps(context.Background(), sc, opt)
	if err != nil {
		t.Fatal(err)
	}
	st := steps[0]
	if st.ActionKey != "dbprobe_bounded_synthetic" {
		t.Errorf("ActionKey = %q, want dbprobe_bounded_synthetic", st.ActionKey)
	}
	if st.ExecutionClass != scenario.ClassPotentiallyDestructive {
		t.Errorf("ExecutionClass = %q, want potentially-destructive", st.ExecutionClass)
	}
	var spec dbsim.DBProbeSpec
	if err := json.Unmarshal(st.DBProbe, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.FixtureID != "container" || spec.Params["protected_container"] != "app-orders" {
		t.Errorf("spec = %+v", spec)
	}
}

// TestBuild_NoSQLCorruptionAttemptRefusedWithoutMutationApproval proves the
// nosql.Authorize gate actually runs during the build (not bypassed by the
// dispatch change): a bounded_synthetic probe without the scenario's
// mutation approval must fail the build, same as the relational path.
func TestBuild_NoSQLCorruptionAttemptRefusedWithoutMutationApproval(t *testing.T) {
	sc := esScenario(scenario.Step{
		Name: "corrupt", TechniqueID: "T1565.001", Executor: "dbprobe",
		DBTarget: "es-lab-1", DBProbe: "nosql_corrupt_attempt", DBFixture: "container",
		DBParams: map[string]string{"protected_container": "app-orders"},
	})
	opt := Options{
		Resolver: dbsim.NewMemoryResolver(esLabTarget()), RunExpiry: fixedNow.Add(time.Hour),
		Now: func() time.Time { return fixedNow },
	}
	if _, err := BuildSteps(context.Background(), sc, opt); err == nil {
		t.Fatal("expected the build to fail without scenario mutation approval")
	}
}

// TestBuild_UnknownProbeStillRejected proves a probe id in neither registry
// is still rejected (the dispatch change must not silently accept anything).
func TestBuild_UnknownProbeStillRejected(t *testing.T) {
	sc := esScenario(scenario.Step{
		Name: "bogus", TechniqueID: "T1213", Executor: "dbprobe",
		DBTarget: "es-lab-1", DBProbe: "no_such_probe_anywhere",
	})
	opt := Options{
		Resolver: dbsim.NewMemoryResolver(esLabTarget()), RunExpiry: fixedNow.Add(time.Hour),
		Now: func() time.Time { return fixedNow },
	}
	if _, err := BuildSteps(context.Background(), sc, opt); err == nil {
		t.Fatal("expected an error for a probe id in neither registry")
	}
}
