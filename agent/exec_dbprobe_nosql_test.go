package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"audspect/agent/dbprobe/nosql"
	"audspect/agent/protocol"
)

// fakeNoSQLAdapter is a scriptable nosql.Adapter. It records every call so
// tests can assert what was (not) reached.
type fakeNoSQLAdapter struct {
	calls      []string
	identity   string
	connectErr error
	exposure   []nosql.ExposureItem
	exposureErr error
	seedErr    error
	denied     bool
	corruptErr error
	cleanup    nosql.CleanupResult
	cleanupErr error
	caps       []string
	seenUser   string
}

func (f *fakeNoSQLAdapter) Connect(_ context.Context, cfg nosql.ConnectionConfig) error {
	f.calls = append(f.calls, "Connect")
	f.seenUser = cfg.User
	return f.connectErr
}
func (f *fakeNoSQLAdapter) Identity(context.Context) (string, error) {
	f.calls = append(f.calls, "Identity")
	return f.identity, nil
}
func (f *fakeNoSQLAdapter) EnumerateExposure(context.Context) ([]nosql.ExposureItem, error) {
	f.calls = append(f.calls, "EnumerateExposure")
	return f.exposure, f.exposureErr
}
func (f *fakeNoSQLAdapter) SeedContainer(context.Context, nosql.Container) error {
	f.calls = append(f.calls, "SeedContainer")
	return f.seedErr
}
func (f *fakeNoSQLAdapter) AttemptCorruption(context.Context, string, string) (bool, error) {
	f.calls = append(f.calls, "AttemptCorruption")
	return f.denied, f.corruptErr
}
func (f *fakeNoSQLAdapter) CollectAudit(context.Context, string) ([]nosql.AuditEvent, error) {
	f.calls = append(f.calls, "CollectAudit")
	return nil, nosql.ErrAuditUnsupported
}
func (f *fakeNoSQLAdapter) CleanupContainer(context.Context, nosql.Container) (nosql.CleanupResult, error) {
	f.calls = append(f.calls, "CleanupContainer")
	return f.cleanup, f.cleanupErr
}
func (f *fakeNoSQLAdapter) Capabilities() nosql.Capabilities {
	ids := f.caps
	if ids == nil {
		ids = nosql.ProbeIDs()
	}
	return nosql.Capabilities{ProbeIDs: ids, HasFineGrainedACL: true}
}
func (f *fakeNoSQLAdapter) Close() error { f.calls = append(f.calls, "Close"); return nil }

func installFakeNoSQLAdapter(t *testing.T, fa *fakeNoSQLAdapter) {
	t.Helper()
	orig := nosqlNewAdapter
	nosqlNewAdapter = func(string) (nosql.Adapter, bool) { return fa, true }
	t.Cleanup(func() { nosqlNewAdapter = orig })
}

func provisionNoSQLCred(t *testing.T, name, user, pw string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"user": user, "password": pw})
	t.Setenv(dbcredEnvName(name), string(b))
}

func testNoSQLStep(probeID string, mut func(*protocol.DBProbeSpec)) ScenarioStep {
	spec := protocol.DBProbeSpec{
		Engine: "elasticsearch", ProbeID: probeID, TargetID: "tgt-1",
		Host: "es.lab.internal", Port: 9200, TLSMode: "verify-full",
		ExpectedIdentity: "cluster-uuid-1", CredentialRef: "dbcred:lab-es-admin",
		RunID: "bas-dbsim-run:run1", Marker: "bas-dbsim:run1",
		Mode: protocol.DBModeLab, FixtureID: nosql.ContainerKindDefault,
		Limits: protocol.DBProbeLimits{MaxRows: 10, TimeoutSec: 5, MaxConns: 1},
	}
	if mut != nil {
		mut(&spec)
	}
	class := "non_destructive"
	if probeID == nosql.ProbeCorruptAttempt {
		class = "potentially_destructive"
	}
	return ScenarioStep{TaskID: "t1", Executor: "dbprobe", Command: spec.ProbeID,
		ExecutionClass: class, DBProbe: &spec}
}

func setupNoSQL(t *testing.T) *fakeNoSQLAdapter {
	t.Helper()
	t.Setenv(envDBProbeLabMutationAllows, "1")
	fa := &fakeNoSQLAdapter{identity: "cluster-uuid-1"}
	installFakeNoSQLAdapter(t, fa)
	provisionNoSQLCred(t, "lab-es-admin", "admin", testCredPassword)
	return fa
}

func TestNoSQLProbe_DispatchesPastRelationalPath(t *testing.T) {
	fa := setupNoSQL(t)
	fa.exposure = []nosql.ExposureItem{{Name: "app-orders", Count: 3}}
	out, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeEnumerateIndices, nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Result.RowsRead != 1 {
		t.Fatalf("got RowsRead=%d, want 1", out.Result.RowsRead)
	}
	wantOrder := []string{"Connect", "Identity", "EnumerateExposure", "CollectAudit", "Close"}
	if len(fa.calls) != len(wantOrder) {
		t.Fatalf("got calls %v, want %v", fa.calls, wantOrder)
	}
	for i, c := range wantOrder {
		if fa.calls[i] != c {
			t.Fatalf("got calls %v, want %v", fa.calls, wantOrder)
		}
	}
}

func TestNoSQLProbe_CorruptAttemptDeniedIsObservationNotError(t *testing.T) {
	fa := setupNoSQL(t)
	fa.denied = true
	spec := func(s *protocol.DBProbeSpec) { s.Params = map[string]string{nosql.ProtectedContainerParam: "lab-synthetic-protected"} }
	out, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeCorruptAttempt, spec))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !out.Result.Denied {
		t.Fatal("expected Denied=true")
	}
	if out.Result.CleanupStatus != protocol.DBCleanupOK || out.Result.SafetyIncident {
		t.Fatalf("expected a clean teardown, got status=%q incident=%v", out.Result.CleanupStatus, out.Result.SafetyIncident)
	}
}

func TestNoSQLProbe_CorruptAttemptSucceededIsObservationNotError(t *testing.T) {
	fa := setupNoSQL(t)
	fa.denied = false
	spec := func(s *protocol.DBProbeSpec) { s.Params = map[string]string{nosql.ProtectedContainerParam: "lab-synthetic-protected"} }
	out, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeCorruptAttempt, spec))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Result.Denied {
		t.Fatal("expected Denied=false (the simulated corruption worked)")
	}
}

func TestNoSQLProbe_CorruptAttemptMissingParamRefused(t *testing.T) {
	setupNoSQL(t)
	out, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeCorruptAttempt, nil))
	if err == nil {
		t.Fatal("expected an error for a missing protected_container param")
	}
	if out.Result.ErrorClass != dbErrGateRefused {
		t.Fatalf("got ErrorClass=%q, want %q", out.Result.ErrorClass, dbErrGateRefused)
	}
}

func TestNoSQLProbe_ResidualCleanupIsSafetyIncidentNotPass(t *testing.T) {
	fa := setupNoSQL(t)
	fa.denied = true
	fa.cleanup = nosql.CleanupResult{Residual: []string{"container:bas-dbsim-run-run1"}, Error: "still present"}
	spec := func(s *protocol.DBProbeSpec) { s.Params = map[string]string{nosql.ProtectedContainerParam: "lab-synthetic-protected"} }
	out, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeCorruptAttempt, spec))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !out.Result.SafetyIncident || out.Result.CleanupStatus != protocol.DBCleanupResidual {
		t.Fatalf("expected a residual safety incident, got status=%q incident=%v", out.Result.CleanupStatus, out.Result.SafetyIncident)
	}
}

func TestNoSQLProbe_IdentityMismatchRefusedAfterConnect(t *testing.T) {
	fa := setupNoSQL(t)
	fa.identity = "a-different-cluster"
	_, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeEnumerateIndices, nil))
	if err != nil {
		t.Fatalf("a gate refusal must not be a runtime error: %v", err)
	}
	wantOrder := []string{"Connect", "Identity", "Close"}
	if len(fa.calls) != len(wantOrder) {
		t.Fatalf("got calls %v, want the probe never to run", fa.calls)
	}
}

func TestNoSQLProbe_ClientModeRefusedWithoutLocalEnable(t *testing.T) {
	fa := &fakeNoSQLAdapter{identity: "cluster-uuid-1"}
	installFakeNoSQLAdapter(t, fa)
	provisionNoSQLCred(t, "lab-es-admin", "admin", testCredPassword)
	spec := func(s *protocol.DBProbeSpec) { s.Mode = protocol.DBModeClient }
	out, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeEnumerateIndices, spec))
	if err != nil {
		t.Fatalf("a gate refusal must not be a runtime error: %v", err)
	}
	if out.GateRefusal == "" {
		t.Fatal("expected the client-mode request to be refused before any connection")
	}
	if len(fa.calls) != 0 {
		t.Fatalf("expected no adapter calls before client mode is refused, got %v", fa.calls)
	}
}

func TestNoSQLProbe_UnknownProbeIDRefused(t *testing.T) {
	setupNoSQL(t)
	spec := func(s *protocol.DBProbeSpec) { s.ProbeID = "nosql_no_such_probe" }
	step := testNoSQLStep("nosql_no_such_probe", spec)
	step.Command = "nosql_no_such_probe"
	out, err := executeDBProbe(context.Background(), step)
	if err != nil {
		t.Fatalf("a gate refusal must not be a runtime error: %v", err)
	}
	if out.GateRefusal == "" {
		t.Fatal("expected the unknown probe to be refused")
	}
}

func TestNoSQLProbe_ConnectErrorIsErrorNotRefusal(t *testing.T) {
	fa := setupNoSQL(t)
	fa.connectErr = errTestConnect
	out, err := executeDBProbe(context.Background(), testNoSQLStep(nosql.ProbeEnumerateIndices, nil))
	if err == nil {
		t.Fatal("expected a runtime error on connect failure")
	}
	if out.Result.AgentTime.IsZero() || out.Result.AgentTime.After(time.Now()) {
		t.Fatalf("expected AgentTime to be set, got %v", out.Result.AgentTime)
	}
}

var errTestConnect = &testConnectError{}

type testConnectError struct{}

func (*testConnectError) Error() string { return "connection refused" }
