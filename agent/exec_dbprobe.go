package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"audspect/agent/dbprobe"
	"audspect/agent/dbprobe/fixtures"
	_ "audspect/agent/dbprobe/mysql"    // registers the "mysql" adapter
	_ "audspect/agent/dbprobe/postgres" // registers the "postgresql" adapter
	// NoSQL corruption-simulation engines (docs/dbsim-nosql-madcat-plan.md),
	// dispatched from executeDBProbe into executeNoSQLProbe in
	// exec_dbprobe_nosql.go.
	"audspect/agent/dbprobe/nosql"
	_ "audspect/agent/dbprobe/nosql/cassandra"     // registers the "cassandra" adapter
	_ "audspect/agent/dbprobe/nosql/couchdb"       // registers the "couchdb" adapter
	_ "audspect/agent/dbprobe/nosql/elasticsearch" // registers the "elasticsearch" adapter
	_ "audspect/agent/dbprobe/nosql/hdfs"          // registers the "hdfs" adapter
	_ "audspect/agent/dbprobe/nosql/mongodb"       // registers the "mongodb" adapter
	_ "audspect/agent/dbprobe/nosql/redis"         // registers the "redis" adapter
	"audspect/agent/protocol"
)

// Agent-local dbprobe policy (spec 8, R8). Read ONLY from the agent's own
// environment (service config / EnvironmentFile / service Environment), never
// from a server payload, and default OFF:
//
//	BAS_DBPROBE_CLIENT_ENABLED=1|true        permit client-mode (read-only) probes
//	BAS_DBPROBE_LAB_MUTATION_ALLOWED=1|true  permit non-read_only probes in lab mode
//
// Credential references resolve via BAS_DBCRED_<NAME> or the local protected
// store; see dbcred.go.
const (
	envDBProbeClientEnabled     = "BAS_DBPROBE_CLIENT_ENABLED"
	envDBProbeLabMutationAllows = "BAS_DBPROBE_LAB_MUTATION_ALLOWED"
)

func envFlagTrue(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true"
}

// dbprobePolicyFromEnv builds the agent-local dbprobe.Policy.
func dbprobePolicyFromEnv() dbprobe.Policy {
	return dbprobe.Policy{
		ClientEnabled:      envFlagTrue(envDBProbeClientEnabled),
		LabMutationAllowed: envFlagTrue(envDBProbeLabMutationAllows),
	}
}

// dbprobeNewAdapter is the adapter factory seam (tests substitute a fake; the
// real registry is populated by the blank imports above).
var dbprobeNewAdapter = dbprobe.New

// withFixtureFn is the fixture lifecycle seam (tests substitute a panicking one
// to prove an unattributable panic is never reported as a clean teardown).
var withFixtureFn = fixtures.WithFixture

// Error classes carried in protocol.DBProbeResult.ErrorClass for outcomes that
// are not a probe observation. The agent never scores; the orchestrator maps
// these (credential_unresolved / adapter_unsupported -> SKIPPED, the rest ->
// ERROR/vetoed).
const (
	dbErrGateRefused          = "gate_refused"
	dbErrCredentialUnresolved = "credential_unresolved"
	dbErrAdapterUnsupported   = "adapter_unsupported"
	dbErrConnect              = "connect_error"
	dbErrIdentity             = "identity_error"
	dbErrProbe                = "probe_error"
	dbErrCancelled            = "cancelled"
	dbErrTimeout              = "timeout"
	dbErrFixture              = "fixture_error"
	dbErrCleanupIncident      = "cleanup_incident"
)

// DBProbeOutcome is the result of executing one dbprobe step. GateRefusal is
// non-empty when the step was refused before any probe SQL ran; Audit holds the
// marker-bearing audit events (the same ones copied into Result.AuditEvents).
type DBProbeOutcome struct {
	Result      protocol.DBProbeResult
	GateRefusal string
	Audit       []dbprobe.AuditEvent
}

func refusal(class, reason string) DBProbeOutcome {
	return DBProbeOutcome{
		Result:      protocol.DBProbeResult{ErrorClass: class, Notes: []string{reason}, AgentTime: time.Now()},
		GateRefusal: reason,
	}
}

// scrub removes the secret and bounds the length of text derived from driver
// errors before it reaches a log, a result or an error value.
func scrubAll(msg string, secrets ...string) string {
	// Longest first so a short value cannot break a longer one apart.
	sorted := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			sorted = append(sorted, s)
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return len(sorted[i]) > len(sorted[j]) })
	for _, s := range sorted {
		msg = strings.ReplaceAll(msg, s, "[redacted]")
	}
	if len(msg) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + "..."
	}
	return msg
}

// expectedExecClass maps a catalog probe class to the signed ExecutionClass the
// orchestrator must have attached (spec A6). Unknown classes map to the most
// restrictive value.
func expectedExecClass(c dbprobe.ProbeClass) string {
	switch c {
	case dbprobe.ClassReadOnly:
		return "non_destructive"
	case dbprobe.ClassBoundedSynthetic:
		return "potentially_destructive"
	default:
		return "destructive"
	}
}

func classifyDBErr(ctx context.Context, err error, fallback string) string {
	switch {
	case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		return dbErrCancelled
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		return dbErrTimeout
	}
	return fallback
}

// dbprobeStepShapeRefusal checks the step-level shape of a dbprobe step that
// is independent of the spec's content: it must carry a spec, no shell
// baggage (payloads, cleanup script) and a Command that is exactly the probe
// id (non-executable text, so B5's local backstop sees nothing to execute).
// Returns "" for a well-formed dbprobe step and for every non-dbprobe step.
func dbprobeStepShapeRefusal(step ScenarioStep) string {
	if !strings.EqualFold(step.Executor, "dbprobe") {
		return ""
	}
	switch {
	case step.DBProbe == nil:
		return "dbprobe step has no probe spec"
	case len(step.Payloads) > 0:
		return "dbprobe step must not carry payloads"
	case step.Cleanup != "":
		return "dbprobe step must not carry a cleanup script"
	case step.Command != step.DBProbe.ProbeID:
		return "dbprobe step command must equal the probe id"
	}
	return ""
}

// executeDBProbe runs one named database probe. Order of operations:
//
//	shape -> ValidateSpec -> catalog lookup -> engine support -> local policy
//	  -> credential ref resolution -> adapter lookup (+ capability check)
//	  ---- no connection is opened by any stage above ----
//	  -> Connect -> Identity -> CheckSpec(identity gate, before any probe SQL)
//	  -> RunProbe -> Close
//
// Refusals return (outcome-with-GateRefusal, nil). Runtime failures (connect,
// identity read, probe, cancel, deadline) return the outcome plus a non-nil
// error and an ErrorClass: they are never a pass.
func executeDBProbe(ctx context.Context, step ScenarioStep) (DBProbeOutcome, error) {
	fail := func(class, reason string) (DBProbeOutcome, error) {
		log.Printf("[dbprobe] %s refused: %s", step.TaskID, reason)
		return refusal(class, reason), nil
	}
	if msg := dbprobeStepShapeRefusal(step); msg != "" {
		return fail(dbErrGateRefused, msg)
	}
	if !strings.EqualFold(step.Executor, "dbprobe") {
		return fail(dbErrGateRefused, "step executor is not dbprobe")
	}
	spec := *step.DBProbe

	// The relational and NoSQL probe catalogs are disjoint (never the same
	// id in both); a probe absent from the relational one is a NoSQL
	// corruption-simulation probe (docs/dbsim-nosql-madcat-plan.md), executed
	// through its own gate and adapter registry, never as an engine
	// conditional inside the relational path below.
	if _, relational := dbprobe.LookupProbe(spec.ProbeID); !relational {
		if _, isNoSQL := nosql.LookupProbe(spec.ProbeID); isNoSQL {
			return executeNoSQLProbe(ctx, step, spec)
		}
	}

	// 1. Validate (catalog membership, engine, mode, limits, host, identity).
	if err := dbprobe.ValidateSpec(spec); err != nil {
		return fail(dbErrGateRefused, err.Error())
	}
	// 2. Catalog lookup: the only source of a probe's class.
	def, ok := dbprobe.LookupProbe(spec.ProbeID)
	if !ok {
		return fail(dbErrGateRefused, fmt.Sprintf("unknown probe %q", spec.ProbeID))
	}
	// 2b. The signed ExecutionClass must equal the mapping of the catalog class
	// (spec A6); a mismatch means the orchestrator and agent disagree about the
	// probe's blast radius, so refuse before any connection.
	if want := expectedExecClass(def.Class); step.ExecutionClass != want {
		return fail(dbErrGateRefused, fmt.Sprintf("signed execution class %q does not match catalog class %q (want %q)",
			step.ExecutionClass, def.Class, want))
	}
	// 3. Probe supports this engine.
	engineOK := false
	for _, e := range def.Engines {
		if e == spec.Engine {
			engineOK = true
		}
	}
	if !engineOK {
		return fail(dbErrAdapterUnsupported, fmt.Sprintf("probe %q does not support engine %q", spec.ProbeID, spec.Engine))
	}
	// 3b. Fixture: FixtureID is the NAME of a catalog fixture seeded for this
	// run. Lab mode only; refused here, before any connection, otherwise.
	var fxSpec dbprobe.FixtureSpec
	if spec.FixtureID != "" {
		if spec.Mode != dbprobe.ModeLab {
			return fail(dbErrGateRefused, "fixtures run only in lab mode: a client-mode step may not carry a fixture id")
		}
		s, ok := fixtures.Lookup(spec.FixtureID)
		if !ok {
			return fail(dbErrGateRefused, fmt.Sprintf("unknown fixture %q", dbprobe.TruncateUTF8(spec.FixtureID, 64)))
		}
		s.RunID = spec.RunID
		fxSpec = s
	}
	// 4. Agent-local policy. CheckSpec is the single implementation of the
	// mode/class rules; identities are pre-matched with a placeholder here so
	// only the policy half can fail. The real identity gate runs after Connect.
	policy := dbprobePolicyFromEnv()
	if err := dbprobe.CheckSpec(spec, def, "policy-precheck", "policy-precheck", policy); err != nil {
		return fail(dbErrGateRefused, err.Error())
	}
	// 5. Credential reference -> secret (local variable only).
	cred, err := resolveDBCredential(spec.CredentialRef)
	if err != nil {
		class := dbErrCredentialUnresolved
		if errors.Is(err, errDBCredBadRef) {
			class = dbErrGateRefused
		}
		return fail(class, err.Error())
	}
	// 6. Adapter for the engine, and it must offer this probe.
	ad, ok := dbprobeNewAdapter(spec.Engine)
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

	// 6b. A fixture-aware probe addresses the run's seeded fixture through the
	// adapter (spec R-Z); an adapter that cannot hold an active fixture cannot
	// run it, and that is known before any connection.
	if dbprobe.NeedsFixtureBinding(def) {
		if _, ok := ad.(dbprobe.FixtureBinder); !ok {
			return fail(dbErrAdapterUnsupported, fmt.Sprintf("adapter for %q cannot bind a fixture for probe %q", spec.Engine, spec.ProbeID))
		}
	}

	// Everything from here on is bounded by the spec's own limits.
	cctx, cancel := dbprobe.WithDeadline(ctx, spec.Limits)
	defer cancel()
	// ad.Close runs with its own ctx-free semantics; it must always happen.
	defer func() { _ = ad.Close() }()

	runtimeErr := func(class, what string, err error) (DBProbeOutcome, error) {
		class = classifyDBErr(cctx, err, class)
		msg := scrubAll(err.Error(), cred.Password, cred.User, spec.Host, spec.ExpectedIdentity)
		log.Printf("[dbprobe] %s %s failed (%s): %s", step.TaskID, what, class, msg)
		return DBProbeOutcome{
			Result: protocol.DBProbeResult{ErrorClass: class, Notes: []string{what + ": " + msg}, AgentTime: time.Now()},
		}, fmt.Errorf("dbprobe %s: %s: %s", what, class, msg)
	}

	cfg := dbprobe.ConnectionConfig{
		Engine: spec.Engine, Host: spec.Host, Port: spec.Port, Database: spec.Database,
		CredentialRef: spec.CredentialRef, TLSMode: spec.TLSMode, TargetID: spec.TargetID,
		User: cred.User, Password: cred.Password, Mode: spec.Mode,
	}
	if err := ad.Connect(cctx, cfg); err != nil {
		return runtimeErr(dbErrConnect, "connect", err)
	}
	observed, err := ad.Identity(cctx)
	if err != nil {
		return runtimeErr(dbErrIdentity, "identity", err)
	}
	// Identity gate: after Connect (the identity needs a connection) but
	// strictly before any probe SQL.
	if err := dbprobe.CheckSpec(spec, def, observed, spec.ExpectedIdentity, policy); err != nil {
		return fail(dbErrGateRefused, err.Error())
	}

	runBody := func() (DBProbeOutcome, error) {
		probeStart := time.Now()
		res, err := ad.RunProbe(cctx, def, spec)
		if err != nil {
			return runtimeErr(dbErrProbe, "probe", err)
		}
		probeEnd := time.Now()
		if res.AgentTime.IsZero() {
			res.AgentTime = time.Now()
		}
		out := DBProbeOutcome{Result: res}
		// Audit readback runs after the probe, on the same connection, whenever
		// the adapter reports a source (client mode included: it is read-only and
		// bounded). Whatever happens here is recorded in AuditStatus; it can never
		// fail the run or make an observation look better than it was.
		out.Audit = collectDBAudit(ctx, ad, spec, cred.User, probeStart, probeEnd, &out.Result,
			cred.Password, cred.User, spec.Host, spec.ExpectedIdentity)
		return out, nil
	}
	// A fixture run may seed and clean up as a privileged account while the
	// probe itself runs as the restricted one (spec SeedCredentialRef). Opened
	// after the identity gate and before any seed statement.
	if spec.FixtureID != "" && spec.SeedCredentialRef != "" {
		pc, ok := ad.(dbprobe.PrivilegedConnector)
		if !ok {
			return fail(dbErrAdapterUnsupported, fmt.Sprintf("adapter for %q cannot open a privileged session for fixture %q", spec.Engine, spec.FixtureID))
		}
		seedCred, err := resolveDBCredential(spec.SeedCredentialRef)
		if err != nil {
			return runtimeErr(dbErrConnect, "privileged credential", err)
		}
		if err := pc.ConnectPrivileged(cctx, dbprobe.ConnectionConfig{
			Engine: spec.Engine, Host: spec.Host, Port: spec.Port, Database: spec.Database,
			CredentialRef: spec.SeedCredentialRef, TLSMode: spec.TLSMode, TargetID: spec.TargetID,
			User: seedCred.User, Password: seedCred.Password, Mode: dbprobe.ModeLab,
		}); err != nil {
			return runtimeErr(dbErrConnect, "privileged connect", err)
		}
	}
	if spec.FixtureID == "" {
		return runBody()
	}

	// Fixture run: seed -> probe -> cleanup -> verify, with teardown guaranteed
	// (fresh bounded context) and any cleanup failure a safety incident that
	// the result carries even if the probe itself succeeded. Seed and cleanup
	// use the caller's context, not the probe's budget.
	var (
		body    DBProbeOutcome
		bodyErr error
		ran     bool
	)
	var (
		ferr     error
		fnPanic  any  // the probe panicked inside fn; WithFixture then tore down normally
		hadPanic bool // distinguishes panic(nil)-free recover from "no panic"
		stray    any  // a panic that escaped WithFixture: no teardown result to attribute
		strayHit bool
	)
	// runBound runs the probe with the seeded fixture active on the adapter when
	// the probe is fixture-aware. The fixture is unbound before WithFixture's
	// teardown on every path, including a panic, so no probe can address it once
	// it is being dropped.
	runBound := func(fx dbprobe.Fixture) (DBProbeOutcome, error) {
		if dbprobe.NeedsFixtureBinding(def) {
			b, ok := ad.(dbprobe.FixtureBinder)
			if !ok {
				return runtimeErr(dbErrFixture, "fixture bind", errors.New("adapter cannot bind a fixture"))
			}
			if err := b.BindFixture(fx); err != nil {
				return runtimeErr(dbErrFixture, "fixture bind", err)
			}
			defer b.UnbindFixture()
		}
		return runBody()
	}
	emptyBody := func(class, note string) DBProbeOutcome {
		return DBProbeOutcome{Result: protocol.DBProbeResult{
			AgentTime: time.Now(), ErrorClass: class,
			Notes: []string{note + " (probe " + spec.ProbeID + ", fixture " + spec.FixtureID + ")"},
		}}
	}
	func() {
		// Defence in depth only: WithFixture guards Seed and fn and re-raises a
		// panic only after teardown, and fn below never lets one through. Anything
		// that still escapes cannot be tied to a completed teardown.
		defer func() {
			if r := recover(); r != nil {
				if pinc, ok := r.(*fixtures.ErrSafetyIncident); ok {
					ferr = pinc
					return
				}
				stray, strayHit = r, true
			}
		}()
		_, ferr = withFixtureFn(ctx, ad, fxSpec, func(fx dbprobe.Fixture) error {
			ran = true
			func() {
				// Capture a probe panic here so WithFixture finishes its normal
				// teardown and returns the real cleanup status.
				defer func() {
					if r := recover(); r != nil {
						fnPanic, hadPanic = r, true
					}
				}()
				body, bodyErr = runBound(fx)
			}()
			if hadPanic {
				return nil
			}
			body.Result.Notes = append(body.Result.Notes, "fixture "+fx.Kind+" seeded as schema "+fixtures.SchemaName(fx.ID))
			return nil
		})
	}()
	if strayHit {
		// No teardown result: never report ok.
		msg := scrubAll(fmt.Sprint(stray), cred.Password, cred.User, spec.Host, spec.ExpectedIdentity)
		out := emptyBody(dbErrFixture, "panic before cleanup could be verified")
		out.Result.CleanupStatus = protocol.DBCleanupFailed
		out.Result.SafetyIncident = true
		log.Printf("[dbprobe] %s panic outside a verified teardown: %s", step.TaskID, msg)
		return out, fmt.Errorf("dbprobe fixture: panic before cleanup could be verified: %s", msg)
	}
	var inc *fixtures.ErrSafetyIncident
	switch {
	case errors.As(ferr, &inc):
		if !ran || hadPanic {
			note := "fixture cleanup incident"
			class := dbErrFixture
			if hadPanic {
				note = "probe panicked: " + scrubAll(fmt.Sprint(fnPanic), cred.Password, cred.User, spec.Host, spec.ExpectedIdentity)
				class = dbErrProbe
			}
			body = emptyBody(class, note)
		}
		body.Result.CleanupStatus = inc.Status
		body.Result.SafetyIncident = true
		if body.Result.ErrorClass == "" {
			body.Result.ErrorClass = dbErrCleanupIncident
		}
		msg := scrubAll(inc.Error(), cred.Password, cred.User, spec.Host, spec.ExpectedIdentity)
		body.Result.Notes = append(body.Result.Notes, "safety incident: "+msg)
		log.Printf("[dbprobe] %s fixture safety incident: %s", step.TaskID, msg)
		return body, fmt.Errorf("dbprobe fixture cleanup: safety incident (%s): %s", inc.Status, msg)
	case ferr != nil:
		// Seed refused or failed. ok only when a teardown actually ran and
		// verified clean (a seed panic after the adapter was reached); every
		// other seed failure left nothing of ours behind.
		out, err := runtimeErr(dbErrFixture, "fixture", ferr)
		out.Result.CleanupStatus = protocol.DBCleanupNotApplicable
		var sp *fixtures.SeedPanic
		if errors.As(ferr, &sp) && sp.TornDown {
			out.Result.CleanupStatus = protocol.DBCleanupOK
		}
		return out, err
	}
	if hadPanic {
		// Probe panicked, WithFixture's teardown completed and verified clean
		// (ferr is nil): an ordinary probe error.
		out, err := runtimeErr(dbErrProbe, "probe", fmt.Errorf("probe panicked: %v", fnPanic))
		out.Result.CleanupStatus = protocol.DBCleanupOK
		return out, err
	}
	body.Result.CleanupStatus = protocol.DBCleanupOK
	return body, bodyErr
}

// collectDBAudit fills res.AuditStatus / res.AuditEvents (and explanatory
// Notes) from the adapter's audit source. The window is
// [probe start - skew, probe end + skew]. It is anchored on the database's own
// clock (res.DBTime, taken inside the probe transaction) when the probe
// reported one, and on the agent clock otherwise; AuditWindowSkew absorbs the
// remaining clock and log-writer lag, and the marker, not the window, ties an
// event to this run. The collection runs under its own deadline, derived from
// the caller's context and the spec's limits rather than the probe context
// (which the probe may have mostly used up).
func collectDBAudit(ctx context.Context, ad dbprobe.Adapter, spec protocol.DBProbeSpec, principal string,
	probeStart, probeEnd time.Time, res *protocol.DBProbeResult, secrets ...string) []dbprobe.AuditEvent {
	if caps := ad.Capabilities(); len(caps.AuditSources) == 0 {
		if caps.AuditError != "" {
			// Discovery met a server timeout/shutdown: the audit state is
			// unknown, which is an error, never "unsupported".
			res.AuditStatus = protocol.DBAuditError
			res.Notes = append(res.Notes, "audit: "+scrubAll(caps.AuditError, secrets...))
			return nil
		}
		res.AuditStatus = protocol.DBAuditUnsupported
		return nil
	}
	anchor := probeStart
	if !res.DBTime.IsZero() {
		anchor = res.DBTime
	}
	q := dbprobe.AuditQuery{
		Marker: spec.Marker, Principal: principal,
		Since: anchor.Add(-dbprobe.AuditWindowSkew),
		Until: anchor.Add(probeEnd.Sub(probeStart) + dbprobe.AuditWindowSkew),
	}
	actx, cancel := dbprobe.WithDeadline(ctx, spec.Limits)
	defer cancel()

	events, err := func() (ev []dbprobe.AuditEvent, err error) {
		defer func() {
			if r := recover(); r != nil {
				ev, err = nil, fmt.Errorf("audit collector panicked: %v", r)
			}
		}()
		if spec.AuditBasis == protocol.DBAuditBasisRoleWindow || spec.AuditBasis == protocol.DBAuditBasisFailedLogin {
			ca, ok := ad.(dbprobe.ConnectionAuditor)
			if !ok {
				return nil, dbprobe.ErrAuditUnsupported
			}
			res.AuditBasis = spec.AuditBasis
			cq := q
			cq.Marker = "" // a connection cannot carry the marker; match by role and window
			if spec.AuditBasis == protocol.DBAuditBasisFailedLogin {
				if res.AuditPrincipal == "" {
					return nil, &dbprobe.AuditIncompleteError{Reason: "the probe reported no throwaway account name to match the refusal under"}
				}
				cq.Principal = res.AuditPrincipal
				cq.Event = dbprobe.EventFailedLogin
			}
			return ca.CollectConnections(actx, cq)
		}
		return ad.CollectAudit(actx, q)
	}()

	// Defence in depth: the adapters already minimise, but the wire result
	// must never carry more than the bound even from a misbehaving adapter.
	if len(events) > dbprobe.AuditMaxEvents {
		events = events[:dbprobe.AuditMaxEvents]
		if err == nil {
			err = &dbprobe.AuditIncompleteError{Reason: "event cap reached"}
		}
	}
	for i := range events {
		events[i].Statement = dbprobe.TruncateUTF8(events[i].Statement, dbprobe.AuditMaxStatementBytes)
	}
	res.AuditStatus = dbprobe.AuditStatusOf(events, err)
	for _, e := range events {
		res.AuditEvents = append(res.AuditEvents, protocol.DBProbeAuditEvent{
			Time: e.Time, Principal: e.Principal, Statement: e.Statement, Source: e.Source})
	}
	switch res.AuditStatus {
	case protocol.DBAuditError:
		msg := scrubAll(err.Error(), secrets...)
		log.Printf("[dbprobe] %s audit collection failed: %s", spec.RunID, msg)
		res.Notes = append(res.Notes, "audit: collection failed: "+msg)
		res.AuditEvents = nil
		events = nil
	case protocol.DBAuditIncomplete:
		res.Notes = append(res.Notes, "audit: "+scrubAll(err.Error(), secrets...))
	case protocol.DBAuditUnsupported:
		res.Notes = append(res.Notes, "audit: no usable audit source on this target")
	}
	return events
}

// execDBProbeStep adapts executeDBProbe to the executor's ExecResult. The typed
// DBProbe field carries the observation; nothing is serialised through Stdout.
// Results are never retryable (isRetryableResult): re-trying a failed
// authentication can lock out the customer's database account.
func execDBProbeStep(parentCtx context.Context, step ScenarioStep) protocol.ExecResult {
	start := time.Now()
	out, err := executeDBProbe(parentCtx, step)
	r := protocol.ExecResult{
		TaskID: step.TaskID, StartedAt: start, ExecutedAt: start,
		DurationMs: time.Since(start).Milliseconds(),
	}
	res := out.Result
	r.DBProbe = &res
	switch {
	case out.GateRefusal != "":
		r.ExitCode = -1
		r.Stderr = "dbprobe refused: " + out.GateRefusal
		if res.ErrorClass == dbErrGateRefused {
			r.Vetoed = true
			r.VetoedActionKey = step.ActionKey
			r.VetoedExecutionClass = step.ExecutionClass
			r.VetoedBlockSource = "dbsim_gate"
		}
	case err != nil:
		r.ExitCode = -1
		r.Stderr = err.Error()
		r.TimedOut = res.ErrorClass == dbErrTimeout
	}
	return r
}
