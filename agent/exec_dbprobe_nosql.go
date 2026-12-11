// NoSQL corruption-simulation execution path (docs/dbsim-nosql-madcat-plan.md).
// A sibling of executeDBProbe in exec_dbprobe.go, not an extension of it: the
// nosql catalog, gate and adapter registry are a disjoint module (see
// agent/dbprobe/nosql), so this file never imports or branches into the
// relational dbprobe package's catalog.
//
// Order of operations mirrors executeDBProbe exactly:
//
//	shape -> catalog lookup -> execution class check -> engine support
//	  -> local policy -> credential ref resolution -> adapter lookup
//	  ---- no connection is opened by any stage above ----
//	  -> Connect -> Identity -> CheckSpec(identity gate, before any probe op)
//	  -> dispatch by probe id -> Close
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"audspect/agent/dbprobe"
	"audspect/agent/dbprobe/nosql"
	"audspect/agent/protocol"
)

// nosqlNewAdapter is the adapter factory seam (tests substitute a fake; the
// real registry is populated by the blank imports in exec_dbprobe.go).
var nosqlNewAdapter = nosql.New

// nosqlExpectedExecClass mirrors expectedExecClass against the nosql
// ProbeClass type.
func nosqlExpectedExecClass(c nosql.ProbeClass) string {
	switch c {
	case nosql.ClassReadOnly:
		return "non_destructive"
	case nosql.ClassBoundedSynthetic:
		return "potentially_destructive"
	default:
		return "destructive"
	}
}

// nosqlContainerName derives this run's throwaway container name from the
// spec's RunID, so a restart cannot collide with an in-flight run and the
// name is valid across every engine's naming rules (lowercase, no ':').
func nosqlContainerName(spec protocol.DBProbeSpec) string {
	return strings.ReplaceAll(spec.RunID, ":", "-")
}

// executeNoSQLProbe is the NoSQL counterpart of executeDBProbe. The caller
// (executeDBProbe) has already run the engine-agnostic shape check.
func executeNoSQLProbe(ctx context.Context, step ScenarioStep, spec protocol.DBProbeSpec) (DBProbeOutcome, error) {
	fail := func(class, reason string) (DBProbeOutcome, error) {
		log.Printf("[dbprobe] %s refused: %s", step.TaskID, reason)
		return refusal(class, reason), nil
	}
	def, ok := nosql.LookupProbe(spec.ProbeID)
	if !ok {
		return fail(dbErrGateRefused, fmt.Sprintf("unknown probe %q", spec.ProbeID))
	}
	if want := nosqlExpectedExecClass(def.Class); step.ExecutionClass != want {
		return fail(dbErrGateRefused, fmt.Sprintf("signed execution class %q does not match catalog class %q (want %q)",
			step.ExecutionClass, def.Class, want))
	}
	engineOK := false
	for _, e := range def.Engines {
		if e == spec.Engine {
			engineOK = true
		}
	}
	if !engineOK {
		return fail(dbErrAdapterUnsupported, fmt.Sprintf("probe %q does not support engine %q", spec.ProbeID, spec.Engine))
	}

	policy := dbprobePolicyFromEnv()
	if err := nosql.CheckSpec(spec, def, "policy-precheck", "policy-precheck", policy); err != nil {
		return fail(dbErrGateRefused, err.Error())
	}

	cred, err := resolveDBCredential(spec.CredentialRef)
	if err != nil {
		class := dbErrCredentialUnresolved
		if errors.Is(err, errDBCredBadRef) {
			class = dbErrGateRefused
		}
		return fail(class, err.Error())
	}

	ad, ok := nosqlNewAdapter(spec.Engine)
	if !ok {
		return fail(dbErrAdapterUnsupported, fmt.Sprintf("no adapter registered for engine %q", spec.Engine))
	}
	offered := false
	for _, id := range ad.Capabilities().ProbeIDs {
		if id == spec.ProbeID {
			offered = true
		}
	}
	if !offered {
		return fail(dbErrAdapterUnsupported, fmt.Sprintf("adapter for %q does not offer probe %q", spec.Engine, spec.ProbeID))
	}

	cctx, cancel := dbprobe.WithDeadline(ctx, spec.Limits)
	defer cancel()
	defer func() { _ = ad.Close() }()

	runtimeErr := func(class, what string, err error) (DBProbeOutcome, error) {
		class = classifyDBErr(cctx, err, class)
		msg := scrubAll(err.Error(), cred.Password, cred.User, spec.Host, spec.ExpectedIdentity)
		log.Printf("[dbprobe] %s %s failed (%s): %s", step.TaskID, what, class, msg)
		return DBProbeOutcome{
			Result: protocol.DBProbeResult{ErrorClass: class, Notes: []string{what + ": " + msg}, AgentTime: time.Now()},
		}, fmt.Errorf("dbprobe %s: %s: %s", what, class, msg)
	}

	cfg := nosql.ConnectionConfig{
		Engine: spec.Engine, Host: spec.Host, Port: spec.Port,
		CredentialRef: spec.CredentialRef, TLSMode: spec.TLSMode,
		ExpectedIdentity: spec.ExpectedIdentity, User: cred.User, Password: cred.Password,
	}
	if err := ad.Connect(cctx, cfg); err != nil {
		return runtimeErr(dbErrConnect, "connect", err)
	}
	observed, err := ad.Identity(cctx)
	if err != nil {
		return runtimeErr(dbErrIdentity, "identity", err)
	}
	if err := nosql.CheckSpec(spec, def, observed, spec.ExpectedIdentity, policy); err != nil {
		return fail(dbErrGateRefused, err.Error())
	}

	switch spec.ProbeID {
	case nosql.ProbeEnumerateIndices:
		return runNoSQLEnumerate(cctx, ad, spec)
	case nosql.ProbeCorruptAttempt:
		return runNoSQLCorruptAttempt(cctx, ad, spec, runtimeErr)
	default:
		return fail(dbErrAdapterUnsupported, fmt.Sprintf("no execution path for probe %q", spec.ProbeID))
	}
}

// runNoSQLEnumerate runs the discovery probe: names and counts only, within
// the target's own scope, capped at Limits.MaxRows.
func runNoSQLEnumerate(ctx context.Context, ad nosql.Adapter, spec protocol.DBProbeSpec) (DBProbeOutcome, error) {
	items, err := ad.EnumerateExposure(ctx)
	if err != nil {
		class := classifyDBErr(ctx, err, dbErrProbe)
		return DBProbeOutcome{Result: protocol.DBProbeResult{
			ErrorClass: class, AgentTime: time.Now(), Notes: []string{"probe: " + scrubAll(err.Error())},
		}}, fmt.Errorf("dbprobe probe: %s: %w", class, err)
	}
	rows := len(items)
	if spec.Limits.MaxRows > 0 && rows > spec.Limits.MaxRows {
		rows = spec.Limits.MaxRows
	}
	res := protocol.DBProbeResult{RowsRead: rows, AgentTime: time.Now(), CleanupStatus: protocol.DBCleanupNotApplicable}
	out := DBProbeOutcome{Result: res}
	out.Audit = collectNoSQLAudit(ctx, ad, spec, &out.Result)
	return out, nil
}

// runNoSQLCorruptAttempt seeds a throwaway container, attempts a
// marker-tagged write into the pre-provisioned protected container under
// that throwaway credential, then tears the throwaway container down with
// verification (a residual object is a safety incident, never a pass).
func runNoSQLCorruptAttempt(
	ctx context.Context, ad nosql.Adapter, spec protocol.DBProbeSpec,
	runtimeErr func(class, what string, err error) (DBProbeOutcome, error),
) (DBProbeOutcome, error) {
	protected := spec.Params[nosql.ProtectedContainerParam]
	if strings.TrimSpace(protected) == "" {
		return DBProbeOutcome{Result: protocol.DBProbeResult{
			ErrorClass: dbErrGateRefused, AgentTime: time.Now(),
			Notes: []string{fmt.Sprintf("probe %q requires a %q param", spec.ProbeID, nosql.ProtectedContainerParam)},
		}}, fmt.Errorf("dbprobe: missing %s param", nosql.ProtectedContainerParam)
	}
	container := nosql.Container{Name: nosqlContainerName(spec), Kind: nosql.ContainerKindDefault}

	if err := ad.SeedContainer(ctx, container); err != nil {
		return runtimeErr(dbErrFixture, "seed", err)
	}

	denied, probeErr := ad.AttemptCorruption(ctx, protected, spec.Marker)

	cleanup, cleanupErr := ad.CleanupContainer(ctx, container)
	cleanupStatus := protocol.DBCleanupOK
	safetyIncident := false
	switch {
	case cleanupErr != nil:
		cleanupStatus, safetyIncident = protocol.DBCleanupFailed, true
	case len(cleanup.Residual) > 0:
		cleanupStatus, safetyIncident = protocol.DBCleanupResidual, true
	}

	if probeErr != nil {
		class := classifyDBErr(ctx, probeErr, dbErrProbe)
		res := protocol.DBProbeResult{
			ErrorClass: class, AgentTime: time.Now(), CleanupStatus: cleanupStatus, SafetyIncident: safetyIncident,
			Notes: []string{"probe: " + scrubAll(probeErr.Error())},
		}
		if safetyIncident {
			res.Notes = append(res.Notes, "cleanup: "+cleanupStatus)
		}
		return DBProbeOutcome{Result: res}, fmt.Errorf("dbprobe probe: %s: %w", class, probeErr)
	}

	res := protocol.DBProbeResult{
		Denied: denied, AgentTime: time.Now(), CleanupStatus: cleanupStatus, SafetyIncident: safetyIncident,
	}
	if safetyIncident {
		res.Notes = append(res.Notes, "cleanup: "+cleanupStatus+": "+cleanup.Error)
	}
	out := DBProbeOutcome{Result: res}
	out.Audit = collectNoSQLAudit(ctx, ad, spec, &out.Result)
	return out, nil
}

// collectNoSQLAudit reads back the marker from whatever audit source the
// adapter has configured. Its own bounded window, separate from the probe's
// budget; whatever happens here can never fail the run or improve its score.
func collectNoSQLAudit(ctx context.Context, ad nosql.Adapter, spec protocol.DBProbeSpec, res *protocol.DBProbeResult) []dbprobe.AuditEvent {
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	events, err := ad.CollectAudit(actx, spec.Marker)
	if len(events) > dbprobe.AuditMaxEvents {
		events = events[:dbprobe.AuditMaxEvents]
	}
	for i := range events {
		events[i].Statement = dbprobe.TruncateUTF8(events[i].Statement, dbprobe.AuditMaxStatementBytes)
	}
	res.AuditStatus = nosql.AuditStatusOf(events, err)
	now := time.Now()
	out := make([]dbprobe.AuditEvent, 0, len(events))
	for _, e := range events {
		out = append(out, dbprobe.AuditEvent{Time: now, Principal: e.Principal, Statement: e.Statement, Source: e.Source})
		res.AuditEvents = append(res.AuditEvents, protocol.DBProbeAuditEvent{
			Time: now, Principal: e.Principal, Statement: e.Statement, Source: e.Source})
	}
	switch res.AuditStatus {
	case protocol.DBAuditError:
		res.Notes = append(res.Notes, "audit: collection failed: "+scrubAll(err.Error()))
		res.AuditEvents = nil
		out = nil
	case protocol.DBAuditUnsupported:
		res.Notes = append(res.Notes, "audit: no usable audit source on this target")
	}
	return out
}
