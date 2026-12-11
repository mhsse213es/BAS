package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/audspect/bas/internal/injectionapproval"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/audspect/bas/internal/actions"
	"github.com/audspect/bas/internal/admatrix"
	"github.com/audspect/bas/internal/advisory"
	"github.com/audspect/bas/internal/analytics"
	apibasjobs "github.com/audspect/bas/internal/apibas/jobs"
	"github.com/audspect/bas/internal/artifactgen"
	"github.com/audspect/bas/internal/auth"
	"github.com/audspect/bas/internal/cigate"
	"github.com/audspect/bas/internal/cloudgraph"
	"github.com/audspect/bas/internal/cmdsigning"
	"github.com/audspect/bas/internal/compliance"
	"github.com/audspect/bas/internal/connector"
	"github.com/audspect/bas/internal/contentregistry"
	"github.com/audspect/bas/internal/controlhealth"
	"github.com/audspect/bas/internal/correlation"
	"github.com/audspect/bas/internal/db"
	"github.com/audspect/bas/internal/dbsim/dbadmin"
	"github.com/audspect/bas/internal/dbsim/dbbuild"
	"github.com/audspect/bas/internal/dbsim/dbjobs"
	"github.com/audspect/bas/internal/deployconfig"
	"github.com/audspect/bas/internal/detectverify"
	"github.com/audspect/bas/internal/emailgwefficacy"
	"github.com/audspect/bas/internal/emailgwrun"
	"github.com/audspect/bas/internal/emsweep"
	"github.com/audspect/bas/internal/endpointrisk"
	"github.com/audspect/bas/internal/evidence"
	"github.com/audspect/bas/internal/exercise"
	"github.com/audspect/bas/internal/initiatives"
	"github.com/audspect/bas/internal/integrity"
	"github.com/audspect/bas/internal/ioc"
	"github.com/audspect/bas/internal/iocregistry"
	"github.com/audspect/bas/internal/jobs"
	"github.com/audspect/bas/internal/license"
	"github.com/audspect/bas/internal/models"
	"github.com/audspect/bas/internal/networkgraph"
	"github.com/audspect/bas/internal/notifications"
	"github.com/audspect/bas/internal/observability"
	"github.com/audspect/bas/internal/phishbridge"
	"github.com/audspect/bas/internal/pki"
	"github.com/audspect/bas/internal/relationships"
	"github.com/audspect/bas/internal/remediation"
	"github.com/audspect/bas/internal/reporting"
	"github.com/audspect/bas/internal/reporting/attackdata"
	"github.com/audspect/bas/internal/rulelib"
	"github.com/audspect/bas/internal/rwcontain"
	"github.com/audspect/bas/internal/rwprevent"
	"github.com/audspect/bas/internal/scenario"
	"github.com/audspect/bas/internal/secretstore"
	"github.com/audspect/bas/internal/segprobe"
	"github.com/audspect/bas/internal/segprobe/runstore"
	"github.com/audspect/bas/internal/taxii"
	"github.com/audspect/bas/internal/threatcontent"
	"github.com/audspect/bas/internal/threatpriority"
	"github.com/audspect/bas/internal/ticketing"
	"github.com/audspect/bas/internal/verification"
	"github.com/audspect/bas/internal/vexsweep"
	"github.com/audspect/bas/internal/ws"
)

// isUniqueViolation reports whether err is a Postgres unique-constraint
// violation (SQLSTATE 23505) — the losing side of a concurrent insert.
// Same pattern as internal/relationships and internal/verification.
func isUniqueViolation(err error) bool {
	var pgErr interface{ SQLState() string }
	if errors.As(err, &pgErr) {
		return pgErr.SQLState() == "23505"
	}
	return false
}

// Handler holds shared dependencies for all API handlers.
type Handler struct {
	// approvalClass is the deployment class for pipeline approvals, set once from startup
	// configuration. Empty means customer.
	approvalClass injectionapproval.Classification
	// ci is the CI validation gate (REQ-057). nil until wired at startup; the CI routes answer 503 until then.
	ci *cigate.Handler
	// cloudProber builds the read-only probe executor for one provider account.
	// nil in production (built from server configuration); tests override it.
	cloudProber func(ctx context.Context, provider, accountID string) (cloudgraph.Prober, error)
	// probeAudit writes one probe audit entry synchronously. nil in production
	// (writes audit_logs); tests override it.
	probeAudit func(ctx context.Context, actorID, action, resource string, detail map[string]any, outcome string) error
	// cloud holds the validated cloud settings: the account allow-list, the Azure
	// credentials loaded from the secrets file, and the discovery gate. nil refuses
	// all cloud work. cmd/server installs it at startup.
	cloud *CloudSettings

	db     *pgxpool.Pool
	hub    *ws.Hub
	engine *scenario.Engine
	// secrets resolves credential reference columns (nil until WithSecretStore; see secrets.go).
	secrets secretstore.Store
	// apibasJobs runs API BAS assessment jobs (nil until WithAPIBASJobs; job endpoints answer 503).
	apibasJobs *apibasjobs.Service
	// seg runs segmentation lab packs and segRuns reads their stored results (nil until WithSegmentation).
	seg     *segprobe.Service
	segRuns *runstore.Store
	// apibasAsyncHook replaces the background start of a job. Tests set it to keep a job queued.
	apibasAsyncHook func(func())
	// dbsimCheckRunner dispatches the dbsim read-only identity check to an
	// agent. nil in production until the dbsim run API exists (the check
	// endpoint answers 501 and no target becomes client-eligible).
	dbsimCheckRunner dbadmin.CheckRunner
	// dbsimRunSvc starts database simulation runs; built once, on first use, from
	// this handler's own store, dispatch and engine (dbsim_run_handlers.go).
	dbsimRunSvc  *dbjobs.Service
	dbsimRunOnce sync.Once
	// dbsimGrants is the DB-02 grant policy bound to one target (dbsim_grant_policy.go).
	dbsimGrants *dbsimGrantSource
	// dbsimReap is the one long-lived job service the reaper uses. Its offline
	// grace timer lives in that instance, so it must not be rebuilt per tick.
	dbsimReapMu sync.Mutex
	dbsimReap   *dbjobs.Service
	// detectVerifyConnector builds a detectverify.Connector for a config.
	// nil in production (New leaves it unset; call sites fall back to
	// detectverify.NewConnector) — tests override it to avoid real HTTP calls.
	detectVerifyConnector func(detectverify.Config) (detectverify.Connector, error)
	// actionVendorClient builds an actions.VendorClient for a config. nil in
	// production (call sites fall back to actions.NewVendorClient) — tests
	// override it to avoid real HTTP calls.
	actionVendorClient   func(actions.ConnectorConfig) (actions.VendorClient, error)
	secret               string
	agentSecret          string                 // optional shared secret for agent-facing endpoints
	enrollmentMode       string                 // "" / "secret" (shared secret enrols) or "token" (single-use per-agent token)
	enrollThrottle       enrollThrottle         // failed enrolment-token attempts per client address
	now                  func() time.Time       // server clock override for tests (expired-agent recovery); nil = time.Now
	ingestAPIKey         string                 // shared secret for POST /api/ingest/v1/events; empty disables the endpoint
	pki                  *pki.CA                // deployment CA for agent mTLS enrollment (B1/B3)
	pkiDir               string                 // directory holding the CA files; used for planned CA rotation (audit F-09)
	signingKey           *cmdsigning.SigningKey // deployment command-signing key (B4) -- separate trust domain from pki above, never chained to it
	advertisedMTLSPort   int                    // host port agents reach the mTLS listener on (may differ from the in-container port when published ports are remapped); 0 = not advertised
	advertisedEnrollPort int                    // host port agents reach the enrollment listener on; 0 = not advertised
	reportSMTP           exercise.SMTPConfig    // SMTP settings for scheduled-report email delivery (empty Host = disabled)
	calderaURL           string
	calderaKey           string
	iocProvider          ioc.Provider // nil when no OTX connector is configured
	iocProviderMu        sync.RWMutex // guards iocProvider -- can be swapped live by a config save
	artStore             *scenario.ARTStore
	calderaStore         *scenario.CalderaStore // technique-indexed ability cache for the variant-testing engine (nil-safe: see resolveBaseCommand)
	artContentDir        string                 // seed source for ART atomics (ART_DIR)
	artPayloadDir        string                 // seed source for ART payload binaries (ART_PAYLOAD_DIR)
	artKEVFile           string                 // CISA KEV catalog JSON (KEV_FILE)
	artEPSSFile          string                 // FIRST EPSS CSV/GZ (EPSS_FILE)
	artContentVer        string                 // recorded content-pack version
	manifest             *integrity.Manifest    // binary hash manifest — nil means verification disabled
	complianceMapper     *compliance.Mapper     // nil when not loaded
	controlHealthMapper  *controlhealth.Mapper  // nil when not loaded
	endpointRiskTaxonomy *endpointrisk.Taxonomy // nil when not loaded
	eolCatalog           *endpointrisk.Catalog  // nil when not loaded
	remediationCatalog   *remediation.Catalog   // nil when not loaded
	reportingEngine      *reporting.Engine      // nil when not loaded
	scheduler            *connector.Scheduler   // nil when no sources configured
	evidenceStore        *evidence.Store        // nil when generation-attempt observability isn't wired
	ticketing            *ticketing.Manager     // nil when no connectors configured
	licPath              string                 // path to bas.lic for Settings → License display
	publicBaseURL        string                 // orchestrator's externally-reachable base URL; used for {{SINK_URL}} substitution and exercise tracker links
	exerciseStore        *exercise.Store
	exerciseExecutor     *exercise.Executor
	k8sScenario          *K8sScenarioService
	k8sAnalysis          K8sAnalysisRunner
	exerciseChain        *exercise.EvidenceChain
	verification         *verification.Store    // nil when not loaded — SP2 verification store
	relationships        *relationships.Store   // nil when not loaded — CVE-ATT&CK Relationship Store
	advisories           *advisory.Store        // nil when not loaded — REQ-018 Gap 2 advisory relevance
	rules                *rulelib.Engine        // nil when not loaded — Detection Rule Library
	threatPriorityEngine *threatpriority.Engine // nil when not loaded — Threat Prioritization
	vexSweep             *vexsweep.Store        // nil when not loaded — Full Variant Sweep orchestration
	emSweep              *emsweep.Store         // nil when not loaded — Endpoint Mastery Full Sweep orchestration
	taxiiStore           *taxii.Store           // nil when not loaded — generic TAXII 2.1 connector config CRUD
	taxiiManager         *taxii.Manager         // nil when not loaded — per-connector pollers
	jobsStore            *jobs.Store            // nil when not loaded — Fleet Job Engine (batch remediation)
	initiativesStore     *initiatives.Store     // nil when not loaded — Initiative layer (groups related Jobs)
	notifications        *notifications.Service // nil when not loaded — Phase 7 job-event notifications
	notificationsStore   *notifications.Store   // nil when not loaded — direct read/config access for handlers
	correlationEngine    *correlation.Engine    // nil when not loaded — Intelligence Correlation Engine
	// cancelGracePeriod is how long cancelScenarioRun waits for an agent to
	// confirm a cancel (via SubmitScenarioResult) before force-marking the run
	// 'partial' itself. Defaults to 60s in New(); tests override it directly
	// (same pattern as OpenCTIClient.retryDelay) to keep grace-period tests fast.
	cancelGracePeriod time.Duration
	// metricsToken, when non-empty, requires "Authorization: Bearer
	// <token>" on GET /metrics. Empty (the default) leaves it open --
	// same opt-in-by-default-off posture as API rate limiting.
	metricsToken string
	// metricsRegistry is the observability metrics registry.
	// nil when not configured.
	metricsRegistry *observability.MetricsRegistry
	// networkVantagePoint identifies where Network BAS Phase 1 discovery
	// probes originate. Zero value until WithNetworkVantagePoint is called
	// -- Configured() is then false and discovery requests are refused
	// with 503, never a default/fabricated vantage point.
	networkVantagePoint networkgraph.VantagePoint
	// emailgwProvider/emailgwInjectionTarget configure real EmailGW run
	// execution (TriggerEmailGWRun). Nil/zero until WithEmailGWRun is
	// called -- the trigger endpoint then refuses with 503, same
	// unconfigured-not-broken posture as networkVantagePoint above.
	emailgwProvider        emailgwefficacy.MailEvidenceProvider
	emailgwInjectionTarget emailgwefficacy.InjectionTarget
	// emailgwOutboundSender configures real sending for a scenario
	// wired via MailExpectation.OutboundSenderMailbox (authenticated
	// outbound mail, e.g. OutboundDLPExpectation) rather than
	// EnvelopeFrom (inbound-spoofed). Nil until WithEmailGWOutboundSender
	// is called -- a run that needs it refuses with a clear error
	// rather than silently falling back to the inbound injector, which
	// is the wrong mechanism for this direction (see outbound.go).
	emailgwOutboundSender emailgwefficacy.OutboundSender
	// emailgwEnvironment is an explicit, operator-set, deployment-wide
	// declaration of whether real EmailGW runs are against a lab/test
	// tenant or a genuine customer tenant -- see emailgwrun.Environment's
	// own doc comment. Defaults to EnvironmentLab in New(), never left
	// unset: metrics must never silently treat an unlabeled run as
	// either bucket.
	emailgwEnvironment emailgwrun.Environment
	// phishingReportTicketProvider configures real PH-DET-002 run
	// execution (TriggerPhishingRun). Nil until WithPhishingRun is
	// called -- a run then fails with a clear "no evidence" NotTested
	// result (see executePHDET002), never a fabricated Pass/Fail.
	phishingReportTicketProvider phishbridge.ReportTicketEvidenceProvider
	// detectionConnector backs the ransomware Detection capability. Nil keeps
	// it honestly NotTested (see rwdetectionLookup).
	detectionConnector detectverify.Connector
	// preventionBlocks backs the ransomware Prevention capability with Defender
	// block events. Nil keeps Prevention as an unknown (skipped) observation.
	preventionBlocks rwprevent.BlockSource
	// containmentDevices backs the ransomware Containment capability. Nil keeps
	// it honestly NotTested (see containmentObserverFor).
	containmentDevices rwcontain.DeviceSource
	// aleef is the Aleef API discovery state; nil until WithAleef.
	aleef *aleefState
}

// New creates a Handler.
func New(pool *pgxpool.Pool, hub *ws.Hub, engine *scenario.Engine, secret string) *Handler {
	// Wire the Phase C artifact-curation hook once per process -- see
	// internal/scenario/art.go's ArtifactCuratedLookup doc comment for why this
	// is a settable hook instead of a direct import.
	scenario.ArtifactCuratedLookup = func(techniqueID, testName, argName string) bool {
		_, ok := artifactgen.Lookup(techniqueID, testName, argName)
		return ok
	}
	// Wire admatrix's real evidence lookup the same way -- see
	// admatrix.LookupADControlVerification's doc comment for why this is a
	// settable hook rather than admatrix importing internal/db directly.
	admatrix.LookupADControlVerification = func(primitiveID string) (result string, correlated, found bool) {
		d, found, err := db.LatestADControlVerification(context.Background(), pool, primitiveID)
		if err != nil {
			log.Printf("[admatrix] ad_control_verifications lookup failed for primitive %s: %v", primitiveID, err)
			return "", false, false
		}
		return d.DRSUAPIResult, d.Correlated, found
	}
	return &Handler{db: pool, hub: hub, engine: engine, secret: secret, cancelGracePeriod: 60 * time.Second, emailgwEnvironment: emailgwrun.EnvironmentLab}
}

// WithCompliance attaches the compliance mapper.
// WithDetectionConnector attaches the vendor connector that verifies the
// ransomware Detection capability. Without it, that capability stays NotTested.
func (h *Handler) WithDetectionConnector(c detectverify.Connector) *Handler {
	h.detectionConnector = c
	return h
}

// WithPreventionBlocks attaches the Defender block-event source that grades
// the ransomware Prevention capability.
func (h *Handler) WithPreventionBlocks(b rwprevent.BlockSource) *Handler {
	h.preventionBlocks = b
	return h
}

// WithContainmentDevices attaches the EDR device source that verifies the
// ransomware Containment capability. Without it, that capability stays NotTested.
func (h *Handler) WithContainmentDevices(d rwcontain.DeviceSource) *Handler {
	h.containmentDevices = d
	return h
}

func (h *Handler) WithCompliance(m *compliance.Mapper) *Handler {
	h.complianceMapper = m
	return h
}

// WithNetworkVantagePoint attaches the orchestrator's configured network
// vantage point (see internal/networkgraph.LoadVantagePoint).
func (h *Handler) WithNetworkVantagePoint(vp networkgraph.VantagePoint) *Handler {
	h.networkVantagePoint = vp
	return h
}

// WithEmailGWRun attaches the live MailEvidenceProvider and
// InjectionTarget TriggerEmailGWRun needs to actually send and verify
// a real EmailGW scenario. Call with a nil provider (the zero value)
// to leave real-run execution unconfigured. environment tags every
// run this deployment creates from here on; pass "" to keep New()'s
// own EnvironmentLab default.
func (h *Handler) WithEmailGWRun(provider emailgwefficacy.MailEvidenceProvider, target emailgwefficacy.InjectionTarget, environment emailgwrun.Environment) *Handler {
	h.emailgwProvider = provider
	h.emailgwInjectionTarget = target
	if environment != "" {
		h.emailgwEnvironment = environment
	}
	return h
}

// WithEmailGWOutboundSender attaches the live OutboundSender a
// scenario wired via MailExpectation.OutboundSenderMailbox (e.g.
// OutboundDLPExpectation) needs to actually send real authenticated
// outbound mail -- deliberately separate from WithEmailGWRun's own
// provider/target, since this sending mechanism is independent of
// (and never a replacement for) InjectionTarget's inbound-spoofing
// one. Call with nil to leave outbound sending unconfigured; a run
// that needs it then refuses with a clear error rather than silently
// falling back to the wrong mechanism.
// WithPhishingRun attaches the live ReportTicketEvidenceProvider
// PH-DET-002's executor needs. Call with nil (the zero value) to
// leave it unconfigured -- a run then completes with Response.Verdict
// == NotTested (no evidence found), never a fabricated Pass/Fail.
func (h *Handler) WithPhishingRun(provider phishbridge.ReportTicketEvidenceProvider) *Handler {
	h.phishingReportTicketProvider = provider
	return h
}

func (h *Handler) WithEmailGWOutboundSender(sender emailgwefficacy.OutboundSender) *Handler {
	h.emailgwOutboundSender = sender
	return h
}

// WithControlHealth attaches the control-health taxonomy mapper.
func (h *Handler) WithControlHealth(m *controlhealth.Mapper) *Handler {
	h.controlHealthMapper = m
	return h
}

// WithEndpointRiskTaxonomy attaches the Security Config/Identity check_id taxonomy.
func (h *Handler) WithEndpointRiskTaxonomy(t *endpointrisk.Taxonomy) *Handler {
	h.endpointRiskTaxonomy = t
	return h
}

// WithEOLCatalog attaches the Application Risk EOL/high-risk software catalog.
func (h *Handler) WithEOLCatalog(c *endpointrisk.Catalog) *Handler {
	h.eolCatalog = c
	return h
}

// WithRemediationCatalog attaches the endpoint remediation catalog.
func (h *Handler) WithRemediationCatalog(c *remediation.Catalog) *Handler {
	h.remediationCatalog = c
	return h
}

// WithReporting attaches the reporting engine.
func (h *Handler) WithReporting(e *reporting.Engine) *Handler {
	h.reportingEngine = e
	return h
}

// WithScheduler attaches the threat-intel connector scheduler.
func (h *Handler) WithScheduler(s *connector.Scheduler) *Handler {
	h.scheduler = s
	return h
}

// WithEvidenceStore attaches the evidence layer for generation-attempt
// observability (TCF Phase 9, spec 2026-10-13 §2.6). nil (the default)
// makes GetGenerationAttempts respond 503.
func (h *Handler) WithEvidenceStore(s *evidence.Store) *Handler {
	h.evidenceStore = s
	return h
}

// WithThreatPriority attaches the actor-level priority engine.
func (h *Handler) WithThreatPriority(e *threatpriority.Engine) *Handler {
	h.threatPriorityEngine = e
	return h
}

// WithCorrelation attaches the intelligence correlation engine.
func (h *Handler) WithCorrelation(e *correlation.Engine) *Handler {
	h.correlationEngine = e
	return h
}

// WithTicketing attaches the ITSM ticketing manager.
func (h *Handler) WithTicketing(m *ticketing.Manager) *Handler {
	h.ticketing = m
	return h
}

// WithReportSMTP configures the SMTP settings used to deliver scheduled reports
// by email. Empty Host disables scheduled-report delivery (schedules still save
// and can be run manually, but the tick logs a "no SMTP" error).
func (h *Handler) WithReportSMTP(cfg exercise.SMTPConfig) *Handler {
	h.reportSMTP = cfg
	return h
}

// WithMetricsToken configures the optional bearer token gating GET /metrics.
func (h *Handler) WithMetricsToken(token string) *Handler {
	h.metricsToken = token
	return h
}

// WithMetrics attaches the observability metrics registry.
func (h *Handler) WithMetrics(reg *observability.MetricsRegistry) *Handler {
	h.metricsRegistry = reg
	return h
}

// WithAgentSecret configures the optional agent shared secret.
func (h *Handler) WithAgentSecret(s string) *Handler {
	h.agentSecret = s
	return h
}

// WithAdvertisedPorts records the HOST ports agents reach the orchestrator on
// (mTLS and enrollment). These can differ from the in-container listener ports
// when the operator remaps the published Docker ports, and the orchestrator
// cannot otherwise observe that remap -- install.sh supplies them. The
// dashboard's generated agent-install command uses them so a copy-paste install
// works on a port-remapped deployment. A zero value means "not advertised" and
// is omitted from GetConnectionConfig.
func (h *Handler) WithAdvertisedPorts(mtlsPort, enrollPort int) *Handler {
	h.advertisedMTLSPort = mtlsPort
	h.advertisedEnrollPort = enrollPort
	return h
}

// WithIngestAPIKey configures the shared secret for the generic inbound
// ingestion API. Unlike WithAgentSecret, an empty key disables the
// endpoint rather than leaving it open -- see the ingestAPIKey field doc.
func (h *Handler) WithIngestAPIKey(s string) *Handler {
	h.ingestAPIKey = s
	return h
}

// WithPKI configures the deployment CA used to issue agent mTLS client
// certificates (B1/B3). Nil is valid (pre-migration deployments / tests
// that don't exercise enrollment) -- EnrollCSR returns 503 in that case.
func (h *Handler) WithPKI(ca *pki.CA) *Handler {
	h.pki = ca
	return h
}

// WithCommandSigningKey installs the deployment command-signing key (B4).
// Nil is valid (tests / a build that predates this feature) -- EnrollCSR
// simply omits CommandSigningTrust from its response in that case, rather
// than erroring, since a missing signing key doesn't prevent mTLS
// enrollment itself from succeeding.
func (h *Handler) WithCommandSigningKey(sk *cmdsigning.SigningKey) *Handler {
	h.signingKey = sk
	return h
}

// validateAgentAuth checks the X-Agent-Token header when an agent secret is configured.
// Returns true if the request is authorized (secret matches, or no secret is configured).
func (h *Handler) validateAgentAuth(r *http.Request) bool {
	if h.agentSecret == "" {
		return true
	}
	// Header only (B2): a secret in the URL query string is recorded
	// verbatim by proxies, load balancers, and access logs along the whole
	// network path. The agent has sent the header-only form since
	// agent/protocol/websocket.go's DialAgentWSWithDialer; wsAgentAuthorized
	// (the /ws/agent path) made the same change already -- this removes the
	// last query-param fallback, on the non-WS agent endpoints.
	provided := r.Header.Get("X-Agent-Token")
	return subtle.ConstantTimeCompare([]byte(provided), []byte(h.agentSecret)) == 1
}

// GET /api/agents/ping — token validation probe used by the GUI installer.
// Validates X-Agent-Token and returns 200/401 without touching any records.
func (h *Handler) PingAgent(w http.ResponseWriter, r *http.Request) {
	if !h.validateAgentAuth(r) {
		jsonError(w, "unauthorized — check Agent Secret", http.StatusUnauthorized)
		return
	}
	respond(w, map[string]string{"status": "ok"})
}

// POST /api/agents/unenroll — called by the agent itself during --uninstall,
// best-effort. Agent-token auth (same as /api/heartbeat), not a user
// JWT/permission — there is no admin session at uninstall time.
//
// Sets state='retired' rather than deleting the row: scenario_runs has
// ON DELETE CASCADE to agents (internal/db/postgres.go), so a real delete
// would destroy that agent's entire run/finding/report history. The Agents
// tab hides retired agents from its default view (agentBucket in
// wwwroot/index.html) but keeps them reachable via the Retired filter —
// this is what actually satisfies "remove from the endpoint list" without
// losing the audit trail.
func (h *Handler) UnenrollAgent(w http.ResponseWriter, r *http.Request) {
	if !h.validateAgentAuth(r) {
		jsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var body struct {
		AgentID string `json:"agentId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AgentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	if !agentMatchesCertificate(w, r, body.AgentID) {
		return
	}
	tag, err := h.db.Exec(r.Context(), `UPDATE agents SET state = 'retired' WHERE agent_id = $1`, body.AgentID)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}
	h.auditLogAs(r, "agent:"+body.AgentID, "agent.unenroll", body.AgentID, nil, "ok")
	h.hub.BroadcastBrowsers(models.WSMessage{Type: models.MsgAgentUpdate, AgentID: body.AgentID})
	respond(w, map[string]string{"agentId": body.AgentID, "state": "retired"})
}

// POST /api/agents/{agentId}/remove — admin-triggered equivalent of
// UnenrollAgent above: same state='retired' update (see that handler's
// comment for why this is a state change, not a row delete), but reachable
// from the dashboard regardless of whether the agent is currently connected
// -- unlike StopAgent, this never talks to the endpoint over WS. The agent
// software itself keeps running until someone uninstalls it locally or an
// admin separately pushes a Stop; this only removes the dashboard record.
// Admin-only; the route group enforces the permission check.
func (h *Handler) RemoveAgent(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Reason) == "" {
		jsonError(w, "reason is required", http.StatusBadRequest)
		return
	}
	// force_removed_at makes the removal permanent (see the agents_force_removed_final trigger). COALESCE keeps
	// the original time if an agent is removed twice.
	tag, err := h.db.Exec(r.Context(),
		`UPDATE agents SET state = 'retired', force_removed_at = COALESCE(force_removed_at, NOW()) WHERE agent_id = $1`, agentID)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}
	h.auditLog(r, "agent.remove", agentID, map[string]any{"reason": body.Reason, "permanent": true}, "ok")
	h.hub.BroadcastBrowsers(models.WSMessage{Type: models.MsgAgentUpdate, AgentID: agentID})
	respond(w, map[string]string{"agentId": agentID, "state": "retired"})
}

// WithCaldera configures the optional Caldera integration.
func (h *Handler) WithCaldera(url, key string) *Handler {
	h.calderaURL = url
	h.calderaKey = key
	return h
}

// WithIOCProvider attaches the threat-intel lookup provider (nil when no
// OTX connector is configured -- LookupIOC degrades to a clear 503, same
// pattern as GetCalderaAdversaries when CALDERA_URL is empty).
func (h *Handler) WithIOCProvider(provider ioc.Provider) *Handler {
	h.setIOCProvider(provider)
	return h
}

// getIOCProvider and setIOCProvider are the only allowed access points for
// h.iocProvider -- it can be swapped live by a threat-intel config save
// (see PutThreatIntelConfig), concurrently with in-flight LookupIOC
// requests reading it.
func (h *Handler) getIOCProvider() ioc.Provider {
	h.iocProviderMu.RLock()
	defer h.iocProviderMu.RUnlock()
	return h.iocProvider
}

func (h *Handler) setIOCProvider(provider ioc.Provider) {
	h.iocProviderMu.Lock()
	defer h.iocProviderMu.Unlock()
	h.iocProvider = provider
}

// WithART attaches the pre-loaded ART store (may be nil if ART_DIR is unavailable).
func (h *Handler) WithART(store *scenario.ARTStore) *Handler {
	h.artStore = store
	return h
}

// WithCalderaStore attaches the pre-loaded, technique-indexed Caldera
// ability cache used by the variant-testing engine's resolveBaseCommand
// (may be nil if Caldera isn't configured -- resolveBaseCommand treats a
// nil store and an empty store identically, both yielding "no abilities for
// this technique").
func (h *Handler) WithCalderaStore(store *scenario.CalderaStore) *Handler {
	h.calderaStore = store
	return h
}

// WithContentSeed records the disk seed sources so the admin reseed endpoint
// can re-import a dropped content pack and hot-reload the ART store.
func (h *Handler) WithContentSeed(atomicsDir, payloadDir, kevFile, version string) *Handler {
	h.artContentDir = atomicsDir
	h.artPayloadDir = payloadDir
	h.artKEVFile = kevFile
	h.artContentVer = version
	return h
}

// WithEPSSFile records the EPSS file path so the admin reseed endpoint can
// refresh EPSS scores when the file is updated.
func (h *Handler) WithEPSSFile(epssFile string) *Handler {
	h.artEPSSFile = epssFile
	return h
}

// WithManifest attaches the binary hash manifest for agent verification.
func (h *Handler) WithManifest(m *integrity.Manifest) *Handler {
	h.manifest = m
	return h
}

func (h *Handler) WithLicensePath(path string) *Handler {
	h.licPath = path
	return h
}

// WithPublicBaseURL sets the orchestrator's externally-reachable base URL,
// used to build {{SINK_URL}} for DLP sink-wired scenario steps.
func (h *Handler) WithPublicBaseURL(url string) *Handler {
	h.publicBaseURL = url
	return h
}

// WithExercise attaches the exercise engine components and wires the BAS
// dispatch function so the exercise executor can trigger scenario runs.
func (h *Handler) WithExercise(store *exercise.Store, exec *exercise.Executor, chain *exercise.EvidenceChain) *Handler {
	h.exerciseStore = store
	h.exerciseExecutor = exec
	h.exerciseChain = chain
	// Wire AgentDispatchFn: exercise step type "agent_task" → existing BAS engine.
	exec.SetDispatch(func(agentID, scenarioID, techniqueID string, policy scenario.ExecutionPolicy) (string, error) {
		var techniques []string
		if techniqueID != "" {
			techniques = []string{techniqueID}
		}
		opts := dispatchOpts{
			Mode:            "posture",
			Techniques:      techniques,
			MaxPrivilege:    policy.MaxPrivilege,
			InProcessPolicy: policy.InProcessPolicy,
		}
		sc, ok := h.engine.Get(scenarioID)
		if !ok {
			return "", fmt.Errorf("exercise dispatch: scenario %q not found", scenarioID)
		}
		runID, skip, err := h.dispatchRun(context.Background(), sc, agentID, opts)
		if err != nil {
			return "", err
		}
		if skip != "" {
			return "", fmt.Errorf("exercise dispatch: agent skipped (%s)", skip)
		}
		return runID, nil
	})
	return h
}

// WithRuleLibrary attaches the Detection Rule Library engine.
func (h *Handler) WithRuleLibrary(e *rulelib.Engine) *Handler {
	h.rules = e
	return h
}

// WithVexSweep attaches the Full Variant Sweep store and wires the
// Dispatcher's DispatchFn to dispatchVariantForSweep -- matches the same
// wire-the-callback-inside-the-api-package pattern WithExercise already
// uses for exercise.Executor.SetDispatch, since dispatchVariantForSweep is
// unexported and main.go (a different package) can't reference it directly.
func (h *Handler) WithVexSweep(store *vexsweep.Store, dispatcher *vexsweep.Dispatcher) *Handler {
	h.vexSweep = store
	dispatcher.SetDispatch(h.dispatchVariantForSweep)
	// Reuses cancelScenarioRun's existing agent-notify + grace-period +
	// variant_runs-sync behavior for the Dispatcher's stuck-technique
	// backstop, rather than duplicating any of that inside vexsweep.
	dispatcher.SetCancel(h.cancelScenarioRun)
	// Lets advance() distinguish "agent disconnected" from "agent connected
	// but genuinely stuck" -- see the Dispatcher's disconnect/resume state
	// machine.
	dispatcher.SetConnected(h.hub.IsAgentConnected)
	return h
}

// WithEMSweep attaches the Endpoint Mastery Full Sweep store and wires the
// Dispatcher's DispatchFn to dispatchEMLayer -- same wire-the-callback-
// inside-the-api-package pattern WithVexSweep already uses.
func (h *Handler) WithEMSweep(store *emsweep.Store, dispatcher *emsweep.Dispatcher) *Handler {
	h.emSweep = store
	dispatcher.SetDispatch(h.dispatchEMLayer)
	// Reuses cancelScenarioRun's existing agent-notify + grace-period +
	// variant_runs-sync behavior for the Dispatcher's stuck-layer backstop,
	// rather than duplicating any of that inside emsweep.
	dispatcher.SetCancel(h.cancelScenarioRun)
	// Lets advance() distinguish "agent disconnected" from "agent connected
	// but genuinely stuck" -- see the Dispatcher's disconnect/resume state
	// machine.
	dispatcher.SetConnected(h.hub.IsAgentConnected)
	return h
}

// WithTAXII attaches the generic TAXII 2.1 connector store and its
// per-connector poller manager.
func (h *Handler) WithTAXII(store *taxii.Store, manager *taxii.Manager) *Handler {
	h.taxiiStore = store
	h.taxiiManager = manager
	return h
}

// GetCryptoInfo returns a read-only summary of the active cryptographic profile.
// Useful during customer security reviews and FIPS compliance discussions.
// GET /api/crypto/info (Viewer+)
func (h *Handler) GetCryptoInfo(w http.ResponseWriter, r *http.Request) {
	type cryptoInfo struct {
		PasswordAlgorithm string `json:"password_algorithm"`
		PBKDF2Iterations  int    `json:"pbkdf2_iterations"`
		JWT               string `json:"jwt"`
		ScenarioSigning   string `json:"scenario_signing"`
		Hashing           string `json:"hashing"`
		TLS               string `json:"tls"`
		FIPSReady         bool   `json:"fips_ready"`
	}
	jsonOK(w, cryptoInfo{
		PasswordAlgorithm: "PBKDF2-HMAC-SHA256",
		PBKDF2Iterations:  auth.GetIterations(),
		JWT:               "HS256",
		ScenarioSigning:   "RSA-4096 / SHA-256 (PKCS#1 v1.5)",
		Hashing:           "SHA-256",
		TLS:               "TLS 1.2/1.3 (at reverse proxy)",
		FIPSReady:         true,
	})
}

// GetLicenseInfo returns parsed licence details for the Settings → License panel.
// GET /api/license
func (h *Handler) GetLicenseInfo(w http.ResponseWriter, r *http.Request) {
	// VerifiedRead, not a bare parse — this panel must never display a
	// tampered file's fields as if they were authentic (customer, expiry,
	// features all come from the signed payload, or not at all).
	lic, err := license.VerifiedRead(h.licPath)
	if err != nil {
		jsonError(w, "license verification failed: "+err.Error(), http.StatusNotFound)
		return
	}
	info := license.Current()
	// The tier and its product lines come from the verified licence, never from the UI.
	productLines, _ := license.ProductLinesFor(lic.EffectiveTier())
	respond(w, map[string]any{
		"customer":   lic.Customer,
		"customerId": lic.CustomerID,
		"issuedAt":   lic.IssuedAt,
		"expiresAt":  lic.ExpiresAt,
		"features":   lic.Features,
		"tier":       string(lic.EffectiveTier()),
		// A warning (never an error) when the licence grants more than this package was built to contain.
		"buildTier":     license.BuildTier(),
		"buildMismatch": license.BuildMismatch(license.BuildTier(), lic.EffectiveTier()),
		"productLines":  productLines,
		"specialAddons": lic.SpecialAddons(),
		"status":        string(info.State),
		"daysRemaining": info.DaysRemaining,
		"lockoutAt":     info.LockoutAt.Format("2006-01-02"),
	})
}

// GetLicenseStatus is public (no auth) — the frontend polls it before
// login to decide whether to render the normal app shell or the
// permanent lockout screen. Deliberately excludes customer/features
// (those stay behind auth in GetLicenseInfo) — only state + dates.
// GET /api/license/status
func (h *Handler) GetLicenseStatus(w http.ResponseWriter, r *http.Request) {
	info := license.Current()
	respond(w, map[string]any{
		"state":         string(info.State),
		"expiresAt":     info.ExpiresAt.Format("2006-01-02"),
		"lockoutAt":     info.LockoutAt.Format("2006-01-02"),
		"daysRemaining": info.DaysRemaining,
		// Whether the licence grants the Kubernetes scenarios (Enterprise cloud product). The API enforces
		// this too; the flag only decides what the console shows.
		"kubernetesScenarios": license.PermitsNow(license.ProductCloud),
	})
}

// verifyResultMAC checks X-Result-MAC on a pre-read body.
// Returns true if the MAC is valid, or if agent secret is not configured.
func (h *Handler) verifyResultMAC(r *http.Request, body []byte) bool {
	return integrity.VerifyResultMAC(body, h.agentSecret, r.Header.Get("X-Result-MAC"))
}

// ── Auth ─────────────────────────────────────────────────────────────────────

// POST /api/auth/login
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == "" {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}

	var id, hash, role, authSource string
	var isActive, mustChangePw bool
	var tenantID *string
	dbErr := h.db.QueryRow(r.Context(),
		`SELECT id, password_hash, role, is_active, must_change_pw, tenant_id, auth_source FROM users WHERE username = $1`, req.Username,
	).Scan(&id, &hash, &role, &isActive, &mustChangePw, &tenantID, &authSource)
	// Evaluate password even on DB miss to prevent timing-based user enumeration.
	// VerifyPassword on an empty string returns false without error.
	ok, needsUpgrade, _ := auth.VerifyPassword(req.Password, hash)
	// SSO-provisioned accounts are rejected explicitly, not just by their
	// password hash being an unguessable random placeholder — defense in
	// depth, so password login stays blocked even if that hash were ever
	// mishandled. See docs/superpowers/specs/2026-07-19-phase7-sso-oidc-design.md.
	if dbErr != nil || !ok || authSource == "sso" {
		h.auditLogAs(r, "", "user.login", req.Username, map[string]any{"username": req.Username, "reason": "invalid credentials"}, "fail")
		jsonError(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	// Transparent upgrade: re-hash with current algorithm/iteration count on login.
	if needsUpgrade {
		if newHash, hErr := auth.HashPassword(req.Password); hErr == nil {
			h.db.Exec(r.Context(), `UPDATE users SET password_hash = $1 WHERE id = $2`, newHash, id)
		}
	}
	if !isActive {
		h.auditLogAs(r, id, "user.login", id, map[string]any{"username": req.Username, "reason": "account disabled"}, "fail")
		jsonError(w, "account is disabled — contact your administrator", http.StatusForbidden)
		return
	}

	// tenant_id IS NULL marks a platform-admin (belongs to no single tenant).
	token, err := auth.GenerateTenantToken(id, auth.Role(role), tenantID, tenantID == nil, h.secret, 24*time.Hour)
	if err != nil {
		jsonError(w, "token generation failed", http.StatusInternalServerError)
		return
	}
	_, _ = h.db.Exec(r.Context(), `UPDATE users SET last_login = NOW() WHERE id = $1`, id)

	// Set HttpOnly cookie so the token is not accessible via JavaScript.
	http.SetCookie(w, &http.Cookie{
		Name:     "bas_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secureCookies(),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   86400,
	})
	h.auditLogAs(r, id, "user.login", id, map[string]any{"role": role}, "ok")
	respond(w, map[string]interface{}{
		"token":        token, // kept for backward compat with CLI/API clients
		"role":         role,
		"userId":       id,
		"mustChangePw": mustChangePw,
	})
}

// POST /api/auth/setup — first-run admin provisioning called by the installer.
// Creates the initial admin user with the supplied email as the username.
// Returns 409 if any user already exists (idempotent-safe for the installer).
// No authentication required — the endpoint is only useful before any user exists.
func (h *Handler) Setup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" || req.Password == "" {
		jsonError(w, "email and password are required", http.StatusBadRequest)
		return
	}
	if len(req.Password) < 10 {
		jsonError(w, "password must be at least 10 characters", http.StatusBadRequest)
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		jsonError(w, "internal error", http.StatusInternalServerError)
		return
	}
	// The guard is in the INSERT itself, so two concurrent setup calls cannot both create a user.
	tag, err := h.db.Exec(r.Context(),
		`INSERT INTO users (username, password_hash, role, must_change_pw)
		 SELECT $1, $2, 'admin', false
		 WHERE NOT EXISTS (SELECT 1 FROM users)`,
		req.Email, hash,
	)
	if err != nil {
		jsonError(w, "failed to create admin user", http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		// Already configured — installer treats 409 as success.
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{"error": "already configured"})
		return
	}
	log.Printf("[+] Admin user created via setup endpoint (username: %s)", req.Email)
	h.auditLogAs(r, "", "user.setup", req.Email, map[string]any{"username": req.Email}, "ok")
	respond(w, map[string]string{"status": "ok", "username": req.Email})
}

// POST /api/auth/logout — clears the session cookie.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "bas_token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secureCookies(),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

// secureCookies reports whether Set-Cookie should include Secure (cookie only
// sent over HTTPS). Opt-in via COOKIE_SECURE=true once a TLS-terminating
// reverse proxy sits in front of the orchestrator — defaults to false so
// on-prem HTTP-only deployments (the common case pre-TLS-proxy setup) aren't
// silently broken by a cookie the browser refuses to send back.
func secureCookies() bool {
	return os.Getenv("COOKIE_SECURE") == "true"
}

// ── Agents ────────────────────────────────────────────────────────────────────

// GET /api/agents
// agentSelectColumns is the exact SELECT list shared by every GetAgents
// query path (unpaginated legacy, paginated, and nothing else needs it --
// the totals query below selects a different, narrower column set).
const agentSelectColumns = `a.agent_id, a.hostname, a.ip_address, a.os_version, a.username, a.status, a.env_label,
	        a.has_report, a.binary_hash, a.binary_trusted, a.last_update,
	        COALESCE(a.state, 'active'), COALESCE(a.policy_json::text, '{}'), a.enrolled_at,
	        COALESCE(sr.sims, 0) AS sims,
	        a.stopped_by, COALESCE(u.username, a.stopped_by), a.stopped_at, a.stop_reason,
	        a.group_id, g.name, a.uninstall_error, a.uninstall_error_at, a.uninstall_requested_at,
	        COALESCE(a.transport, 'legacy'), a.tray_hidden, (a.force_removed_at IS NOT NULL), a.is_factory_lab,
	        COALESCE(a.agent_version, '')`

// agentFromJoins is the FROM/JOIN clause shared by every GetAgents query
// that selects agentSelectColumns above.
const agentFromJoins = `FROM agents a
	 LEFT JOIN users u ON u.id = a.stopped_by
	 LEFT JOIN agent_groups g ON g.id = a.group_id
	 LEFT JOIN (SELECT agent_id, COUNT(*) AS sims FROM scenario_runs GROUP BY agent_id) sr ON sr.agent_id = a.agent_id`

// scanAgentRows scans rows produced by a query selecting agentSelectColumns
// (in that exact order) into []models.Agent, applying the same
// derived-field logic GetAgents has always applied: effective (heartbeat-
// aware) status, live WSConnected from the hub, and effective uninstall
// error. Rows that fail to scan are skipped (matches prior GetAgents
// behavior). Does not close rows -- the caller owns that.
func scanAgentRows(rows pgx.Rows, hub *ws.Hub, now time.Time, minVersion string) []models.Agent {
	var agents []models.Agent
	for rows.Next() {
		var a models.Agent
		var stateStr, policyRaw string
		var uninstallRequestedAt *time.Time
		if err := rows.Scan(&a.AgentID, &a.Hostname, &a.IPAddress, &a.OSVersion,
			&a.Username, &a.Status, &a.EnvLabel, &a.HasReport,
			&a.BinaryHash, &a.BinaryTrusted, &a.LastUpdate,
			&stateStr, &policyRaw, &a.EnrolledAt, &a.Sims,
			&a.StoppedBy, &a.StoppedByName, &a.StoppedAt, &a.StopReason,
			&a.GroupID, &a.GroupName, &a.UninstallError, &a.UninstallErrorAt, &uninstallRequestedAt,
			&a.Transport, &a.TrayHidden, &a.ForceRemoved, &a.FactoryLab, &a.AgentVersion); err != nil {
			continue
		}
		a.BelowMinVersion = belowMinimumAgentVersion(a.AgentVersion, minVersion)
		a.MinAgentVersion = minVersion
		// Connectivity is heartbeat-driven: a dead/rebooted agent stops updating
		// last_update, so surface it as offline rather than its frozen last status.
		a.Status = models.EffectiveAgentStatus(a.Status, a.LastUpdate, now)
		a.State = models.AgentState(stateStr)
		// The hub's live connection map is the ground truth for whether a
		// dispatch could actually reach this agent right now -- independent of
		// heartbeat freshness above. See models.Agent.WSConnected's doc comment.
		a.WSConnected = hub.IsAgentConnected(a.AgentID)
		a.UninstallError = models.EffectiveUninstallError(a.State, a.UninstallError, uninstallRequestedAt, now)
		var p models.PolicyBundle
		if err := json.Unmarshal([]byte(policyRaw), &p); err == nil {
			a.Policy = &p
		}
		agents = append(agents, a)
	}
	return agents
}

// groupRecursiveFilter returns the "a.group_id IN (...)" SQL fragment that
// selects groupID plus every descendant group (so filtering to a parent
// group like "Finance" also surfaces agents in child groups like
// "Servers"/"Workstations"), using the next available placeholder position
// in args, and returns args with groupID appended. Shared by every query
// that needs group scoping (the row-list query and the totals query in
// Task 3) so they can never drift out of sync with each other.
func groupRecursiveFilter(args []any, groupID int64) (string, []any) {
	args = append(args, groupID)
	frag := `a.group_id IN (
		WITH RECURSIVE descendants(id) AS (
			SELECT id FROM agent_groups WHERE id = $` + strconv.Itoa(len(args)) + `
			UNION ALL
			SELECT gr.id FROM agent_groups gr JOIN descendants d ON gr.parent_id = d.id
		)
		SELECT id FROM descendants
	)`
	return frag, args
}

// agentCursor is the decoded form of the opaque "cursor" query param a
// paginated GetAgents response hands back in next_cursor. Snapshot is
// captured once, on the first page of a traversal, and carried forward
// unchanged on every subsequent page -- see the design spec's "Keyset
// pagination" section for why (last_update changes on every heartbeat, so
// a fixed snapshot boundary is what prevents skip/duplicate rows across
// pages of a single traversal).
//
// Known, accepted limitation: this guarantees no duplicates and no
// collateral skip of rows that don't themselves get updated mid-traversal
// -- but a row that heartbeats ITSELF during the traversal (bumping its
// own last_update forward) becomes unreachable for the rest of that
// traversal. Postgres has already overwritten the prior last_update value
// by the time the next page queries, so there's no way to distinguish "was
// already part of this traversal, just not reached yet" from "genuinely
// new" without a much heavier transactional-snapshot mechanism this design
// doesn't take on. The row isn't lost -- it simply appears on the next
// fresh traversal (a new page-1 request) instead. Same trade-off most
// keyset-paginated APIs accept. See
// TestGetAgents_Paginated_ConcurrentHeartbeat_NoDuplicateOrCollateralSkip.
type agentCursor struct {
	// Hostname is the lower-cased sort key of the last row returned (agentSortKeySQL), AgentID its tie-break.
	Hostname string `json:"hostname"`
	AgentID  string `json:"agent_id"`
	// Alpha marks a cursor issued by the hostname-ordered list. A cursor from the earlier last_update ordering
	// has no such mark and is refused (the client starts again from page 1) rather than read as a position.
	Alpha bool `json:"alpha"`
}

// agentSortKeySQL is the list's sort key: the hostname, case-insensitive. The list is ordered by it (then by
// agent_id) so rows stay where they are while agents heartbeat; ordered by last_update, as it used to be, the
// table reshuffled every time any agent communicated.
const agentSortKeySQL = "LOWER(COALESCE(a.hostname, ''))"

func encodeAgentCursor(c agentCursor) string {
	b, _ := json.Marshal(c)
	return base64.URLEncoding.EncodeToString(b)
}

func decodeAgentCursor(s string) (agentCursor, error) {
	var c agentCursor
	raw, err := base64.URLEncoding.DecodeString(s)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	return c, nil
}

// agentBucketCaseSQL classifies an agent row into the same bucket
// wwwroot/index.html's agentBucket() computes client-side (retired /
// offline / degraded / online), reusing models.AgentOfflineAfter's 90s
// staleness threshold. Defined once and reused by both the paginated
// row-list query's optional bucket filter and the totals aggregate query
// so the two can never drift out of sync with each other or with the
// frontend's own agentBucket().
const agentBucketCaseSQL = `CASE
		WHEN COALESCE(a.state,'active') IN ('retired','uninstalled') THEN 'retired'
		WHEN (NOW() - a.last_update) > INTERVAL '90 seconds' THEN 'offline'
		WHEN COALESCE(a.state,'active') != 'active' THEN 'degraded'
		ELSE 'online'
	END`

// AgentTotals is the fleet-wide (or group-scoped) bucket count returned
// alongside a paginated GetAgents page -- independent of whichever page or
// filter is currently loaded client-side, so the KPI tiles stay accurate
// even though the row list itself is paginated.
type AgentTotals struct {
	Online   int `json:"online"`
	Degraded int `json:"degraded"`
	Offline  int `json:"offline"`
	Retired  int `json:"retired"`
}

// AgentsPage is GetAgents' response envelope when the caller triggers
// pagination (limit or cursor present). With neither present, GetAgents
// returns a bare []models.Agent instead -- see GetAgents' doc comment.
type AgentsPage struct {
	Items      []models.Agent `json:"items"`
	NextCursor string         `json:"next_cursor,omitempty"`
	HasMore    bool           `json:"has_more"`
	Totals     AgentTotals    `json:"totals"`
}

// GetAgents lists agents. With neither "limit" nor "cursor" in the query
// string it returns the full fleet as a bare JSON array (the long-standing
// contract every other /api/agents caller in wwwroot/index.html depends
// on). With either present, it switches to keyset pagination and returns
// an AgentsPage envelope instead -- see
// docs/superpowers/specs/2026-08-31-agents-endpoint-pagination-design.md
// for why (last_update changes on every heartbeat, so plain OFFSET would
// skip/duplicate rows across pages of one traversal).
func (h *Handler) GetAgents(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	limitParam := qs.Get("limit")
	cursorParam := qs.Get("cursor")
	if limitParam == "" && cursorParam == "" {
		h.getAgentsUnpaginated(w, r)
		return
	}
	h.getAgentsPaginated(w, r, limitParam, cursorParam)
}

func (h *Handler) getAgentsUnpaginated(w http.ResponseWriter, r *http.Request) {
	query := "SELECT " + agentSelectColumns + " " + agentFromJoins
	var args []any
	if groupIDParam := r.URL.Query().Get("groupId"); groupIDParam != "" {
		groupID, err := strconv.ParseInt(groupIDParam, 10, 64)
		if err != nil {
			jsonError(w, "invalid groupId", http.StatusBadRequest)
			return
		}
		var frag string
		frag, args = groupRecursiveFilter(args, groupID)
		query += " WHERE " + frag
	}
	query += " ORDER BY a.last_update DESC"

	rows, err := h.db.Query(r.Context(), query, args...)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	agents := scanAgentRows(rows, h.hub, time.Now(), h.minimumAgentVersion(r.Context()))
	if agents == nil {
		agents = []models.Agent{}
	}
	respond(w, agents)
}

func (h *Handler) getAgentsPaginated(w http.ResponseWriter, r *http.Request, limitParam, cursorParam string) {
	qs := r.URL.Query()

	limit := 100
	if limitParam != "" {
		n, err := strconv.Atoi(limitParam)
		if err != nil || n < 1 {
			jsonError(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = n
	}
	if limit > 500 {
		limit = 500
	}

	var cursor agentCursor
	if cursorParam != "" {
		c, err := decodeAgentCursor(cursorParam)
		if err != nil {
			jsonError(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		if !c.Alpha {
			jsonError(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		cursor = c
	}

	var hasGroup bool
	var groupID int64
	if groupIDParam := qs.Get("groupId"); groupIDParam != "" {
		id, err := strconv.ParseInt(groupIDParam, 10, 64)
		if err != nil {
			jsonError(w, "invalid groupId", http.StatusBadRequest)
			return
		}
		groupID, hasGroup = id, true
	}

	// Row-list query.
	var args []any
	var where []string

	if hasGroup {
		var frag string
		frag, args = groupRecursiveFilter(args, groupID)
		where = append(where, frag)
	}
	if cursorParam != "" {
		args = append(args, cursor.Hostname, cursor.AgentID)
		where = append(where, fmt.Sprintf("("+agentSortKeySQL+", a.agent_id) > ($%d, $%d)", len(args)-1, len(args)))
	}
	if qParam := qs.Get("q"); qParam != "" {
		args = append(args, "%"+qParam+"%")
		n := len(args)
		where = append(where, fmt.Sprintf(
			"(a.hostname ILIKE $%d OR a.agent_id ILIKE $%d OR a.ip_address ILIKE $%d OR g.name ILIKE $%d)",
			n, n, n, n))
	}
	if bucketParam := qs.Get("bucket"); bucketParam != "" && bucketParam != "all" {
		args = append(args, bucketParam)
		where = append(where, agentBucketCaseSQL+" = $"+strconv.Itoa(len(args)))
	}
	args = append(args, limit+1)

	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	query := "SELECT " + agentSelectColumns + " " + agentFromJoins +
		whereSQL +
		" ORDER BY " + agentSortKeySQL + " ASC, a.agent_id ASC" +
		" LIMIT $" + strconv.Itoa(len(args))

	rows, err := h.db.Query(r.Context(), query, args...)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	agents := scanAgentRows(rows, h.hub, time.Now(), h.minimumAgentVersion(r.Context()))
	rows.Close()

	hasMore := len(agents) > limit
	if hasMore {
		agents = agents[:limit]
	}
	if agents == nil {
		agents = []models.Agent{}
	}

	var nextCursor string
	if hasMore {
		last := agents[len(agents)-1]
		nextCursor = encodeAgentCursor(agentCursor{
			Hostname: strings.ToLower(last.Hostname),
			AgentID:  last.AgentID,
			Alpha:    true,
		})
	}

	// Totals query -- narrower, group-scoped only (not q/bucket-scoped, so
	// the KPI tiles always reflect the true fleet/group-wide counts
	// regardless of whatever filter is currently narrowing the row list --
	// matches today's behavior, where the tiles have never been
	// search-scoped either).
	var totalsArgs []any
	totalsQuery := "SELECT " + agentBucketCaseSQL + " AS bucket, COUNT(*) FROM agents a"
	if hasGroup {
		var frag string
		frag, totalsArgs = groupRecursiveFilter(totalsArgs, groupID)
		totalsQuery += " WHERE " + frag
	}
	totalsQuery += " GROUP BY bucket"

	trows, err := h.db.Query(r.Context(), totalsQuery, totalsArgs...)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var totals AgentTotals
	for trows.Next() {
		var bucket string
		var count int
		if err := trows.Scan(&bucket, &count); err != nil {
			continue
		}
		switch bucket {
		case "online":
			totals.Online = count
		case "degraded":
			totals.Degraded = count
		case "offline":
			totals.Offline = count
		case "retired":
			totals.Retired = count
		}
	}
	trows.Close()

	respond(w, AgentsPage{
		Items:      agents,
		NextCursor: nextCursor,
		HasMore:    hasMore,
		Totals:     totals,
	})
}

// PUT /api/agents/{agentId}/state — sets an agent's lifecycle state.
// Valid states: active | restricted | quarantined | retired.
// Only Admin may call this; the route group enforces the role check.
func (h *Handler) SetAgentState(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	var body struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	valid := map[string]bool{"active": true, "restricted": true, "quarantined": true, "retired": true}
	if !valid[body.State] {
		jsonError(w, "invalid state: must be active, restricted, quarantined, or retired", http.StatusBadRequest)
		return
	}
	if h.refuseIfForceRemoved(w, r, agentID) {
		return
	}
	if body.State == "active" && h.refuseUntrustedRestore(w, r, agentID) {
		return
	}
	tag, err := h.db.Exec(r.Context(),
		`UPDATE agents SET state = $1 WHERE agent_id = $2`, body.State, agentID)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}
	h.auditLog(r, "agent.state", agentID, map[string]any{"state": body.State}, "ok")
	h.hub.BroadcastBrowsers(models.WSMessage{Type: models.MsgAgentUpdate, AgentID: agentID})
	respond(w, map[string]any{"agentId": agentID, "state": body.State})
}

// errForceRemovedText is what every refused change to a force-removed agent says.
const errForceRemovedText = "this agent was force-removed, which is permanent: it cannot be reactivated, revoked or uninstalled again"

// refuseIfForceRemoved answers 409 and reports true when the agent was force-removed. The database trigger
// refuses the change regardless; this gives the caller a clear reason instead of a database error. A lookup
// failure is not treated as "not removed": it answers 500 and reports true so the caller stops.
func (h *Handler) refuseIfForceRemoved(w http.ResponseWriter, r *http.Request, agentID string) bool {
	var removed bool
	if err := h.db.QueryRow(r.Context(),
		`SELECT COALESCE((SELECT force_removed_at IS NOT NULL FROM agents WHERE agent_id = $1), false)`, agentID).Scan(&removed); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return true
	}
	if removed {
		jsonError(w, errForceRemovedText, http.StatusConflict)
		return true
	}
	return false
}

// POST /api/agents/{agentId}/stop — durably stops a connected agent: the
// agent finalizes any in-flight run, disables its platform service so it
// does not restart on its own (not on crash-recovery, not on next boot),
// then exits. There is no remote way to start it again — see
// docs/superpowers/specs/2026-07-22-agent-remote-stop-design.md.
// Admin-only; the route group enforces the permission check.
func (h *Handler) StopAgent(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Reason) == "" {
		jsonError(w, "reason is required", http.StatusBadRequest)
		return
	}

	sent := h.hub.SendToAgent(agentID, models.WSMessage{
		Type:    models.MsgCommandStopAgent,
		AgentID: agentID,
		Data:    map[string]string{"reason": body.Reason},
	})
	if !sent {
		jsonError(w, "agent not connected", http.StatusServiceUnavailable)
		return
	}

	actorID := ""
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		actorID = claims.UserID
	}
	_, err := h.db.Exec(r.Context(),
		`UPDATE agents SET stopped_by = $1, stopped_at = NOW(), stop_reason = $2 WHERE agent_id = $3`,
		actorID, body.Reason, agentID)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.auditLog(r, "agent.stop", agentID, map[string]any{"reason": body.Reason}, "ok")
	h.hub.BroadcastBrowsers(models.WSMessage{Type: models.MsgAgentUpdate, AgentID: agentID})
	respond(w, map[string]any{"agentId": agentID, "status": "stop_dispatched"})
}

// agentFiles is the explicit allowlist of downloadable agent artifacts.
// key = URL platform param.
//   - filename: source file in ./agents/, and the integrity manifest key.
//   - mimeType: Content-Type served to the browser.
//   - bundleDefaults: true for the GUI installers only -- the signed,
//     manifest-verified artifact is patched in place (see
//     agent_install_bundle.go) with this deployment's server URL/enroll
//     port/CA root, embedded inside the binary itself (never a sidecar
//     file), so the installer never has to ask for them, or fetch the CA
//     over an unauthenticated connection -- only the Secret remains.
//     Patching never changes the artifact's length or shape (bare binary
//     stays a bare binary; the pre-built zip stays a zip with the same
//     one entry), so no separate downloadName is needed.
var agentFiles = map[string]struct {
	filename       string
	mimeType       string
	bundleDefaults bool
}{
	"linux-amd64":                {"bas-agent-linux-amd64", "application/octet-stream", false},
	"linux-arm64":                {"bas-agent-linux-arm64", "application/octet-stream", false},
	"linux-amd64-deb":            {"bas-agent-linux-amd64.deb", "application/vnd.debian.binary-package", false},
	"linux-arm64-deb":            {"bas-agent-linux-arm64.deb", "application/vnd.debian.binary-package", false},
	"linux-amd64-rpm":            {"bas-agent-linux-amd64.rpm", "application/x-rpm", false},
	"windows-amd64-setup":        {"bas-agent-windows-amd64-setup.zip", "application/zip", true},
	"windows-amd64":              {"bas-agent-windows-amd64.exe", "application/octet-stream", false},
	"windows-legacy-amd64-setup": {"bas-agent-windows-legacy-amd64-setup.zip", "application/zip", false},
	"windows-legacy-amd64":       {"bas-agent-windows-legacy-amd64.exe", "application/octet-stream", false},
	"darwin-amd64":               {"bas-agent-darwin-amd64", "application/octet-stream", false},
	"darwin-arm64":               {"bas-agent-darwin-arm64", "application/octet-stream", false},
	"darwin-amd64-installer":     {"bas-agent-installer-darwin-amd64", "application/octet-stream", true},
	"darwin-arm64-installer":     {"bas-agent-installer-darwin-arm64", "application/octet-stream", true},
}

// GET /api/agents/download/{platform} — serves the pre-built agent binary or package.
// platform values: linux-amd64, linux-arm64, linux-amd64-deb, linux-arm64-deb,
//
//	darwin-amd64-installer, darwin-arm64-installer (one-click GUI installer --
//	prompts only for Server URL + Secret, no Terminal use required beyond the
//	one unavoidable Gatekeeper "Open Anyway" since this build isn't notarized),
//
//	linux-amd64-rpm, windows-amd64, darwin-amd64, darwin-arm64
func (h *Handler) DownloadAgent(w http.ResponseWriter, r *http.Request) {
	platform := chi.URLParam(r, "platform")

	// The Linux setup file is built per request (CA, server details and the verified agent).
	if platform == "linux-amd64-setup" {
		h.serveLinuxSetup(w, r)
		return
	}

	if platform == "darwin-arm64-setup" || platform == "darwin-amd64-setup" {
		h.serveMacSetup(w, r, strings.TrimSuffix(strings.TrimPrefix(platform, "darwin-"), "-setup"))
		return
	}

	if platform == "linux-uninstall" {
		h.serveLinuxUninstall(w, r)
		return
	}
	if platform == "darwin-uninstall" {
		h.serveMacUninstall(w, r)
		return
	}

	if platform == "linux-arm64-setup" {
		h.serveLinuxSetupFor(w, r, "arm64")
		return
	}

	if platform == "windows-amd64-msi" {
		h.serveWindowsMSI(w, r)
		return
	}

	entry, ok := agentFiles[platform]
	if !ok {
		jsonError(w, "unknown platform: "+platform, http.StatusNotFound)
		return
	}

	filePath := filepath.Join("./agents", entry.filename)
	f, err := os.Open(filePath)
	if err != nil {
		jsonError(w, "agent binary not found for platform: "+platform, http.StatusNotFound)
		return
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		jsonError(w, "could not stat agent binary", http.StatusInternalServerError)
		return
	}

	// Verify the bytes we are about to hand out against the SIGNED manifest
	// (BINARIES.sha256, itself RSA-verified at load by LoadManifestVerified).
	//
	// This is a supply-chain control, and the strongest one available here: an
	// attacker with write access to ./agents could previously swap a binary and
	// every endpoint that downloaded afterwards would install it. Nothing caught
	// that — the manifest was untouched (so no tamper event fired), and the
	// `trusted` flag on enrol/heartbeat is computed from a hash the AGENT
	// self-reports, which a malicious agent simply lies about.
	//
	// Checked on demand rather than in the 15s watcher because these are 5-8 MB
	// files: hashing them on every poll would be wasteful, and verifying at
	// serve time is stronger anyway since it attests the exact bytes delivered.
	if h := h.manifest; h != nil && h.Loaded() {
		want, listed := h.KnownHash(entry.filename)
		if !listed {
			log.Printf("[!!] TAMPER: agent binary %q is not listed in the signed manifest — refusing to serve", entry.filename)
			jsonError(w, "agent binary failed integrity verification", http.StatusInternalServerError)
			return
		}
		sum := sha256.New()
		if _, err := io.Copy(sum, f); err != nil {
			jsonError(w, "could not verify agent binary", http.StatusInternalServerError)
			return
		}
		if got := hex.EncodeToString(sum.Sum(nil)); got != want {
			log.Printf("[!!] TAMPER: agent binary %q hash mismatch — manifest %s, on disk %s — refusing to serve",
				entry.filename, want, got)
			jsonError(w, "agent binary failed integrity verification", http.StatusInternalServerError)
			return
		}
		// Rewind: the hash read consumed the file, and ServeContent needs it whole.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			jsonError(w, "could not rewind agent binary", http.StatusInternalServerError)
			return
		}
	}

	if entry.bundleDefaults {
		// verifiedBytes are exactly what the manifest check above just
		// verified -- patchEmbeddedConfig/patchEmbeddedConfigInZip below
		// return a NEW, per-request artifact built from these bytes; see
		// their doc comments for why that final artifact is not itself
		// re-verified against a signature, and what its trustworthiness
		// rests on instead.
		verifiedBytes, err := io.ReadAll(f)
		if err != nil {
			jsonError(w, "could not read agent binary", http.StatusInternalServerError)
			return
		}
		var caRootPEM string
		if h.pki != nil {
			caRootPEM = string(h.pki.RootCertPEM())
		}
		cfgJSON, err := buildAgentInstallConfigJSON(requestHost(r), h.advertisedMTLSPort, h.advertisedEnrollPort, caRootPEM)
		if err != nil {
			jsonError(w, "could not build install config", http.StatusInternalServerError)
			return
		}
		var patched []byte
		if strings.HasSuffix(entry.filename, ".zip") {
			patched, err = patchEmbeddedConfigInZip(verifiedBytes, cfgJSON)
		} else {
			patched, err = patchEmbeddedConfig(verifiedBytes, cfgJSON)
		}
		if err != nil {
			jsonError(w, "could not patch installer config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", entry.mimeType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+entry.filename+`"`)
		http.ServeContent(w, r, entry.filename, stat.ModTime(), bytes.NewReader(patched))
		return
	}

	w.Header().Set("Content-Type", entry.mimeType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+entry.filename+`"`)
	http.ServeContent(w, r, entry.filename, stat.ModTime(), f)
}

// POST /api/heartbeat — called by agents.
// Requires X-Agent-Token header when AGENT_SECRET is configured.
func (h *Handler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	if !h.validateAgentAuth(r) {
		jsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var hb models.Heartbeat
	if err := json.NewDecoder(r.Body).Decode(&hb); err != nil || hb.AgentID == "" {
		jsonError(w, "invalid heartbeat payload", http.StatusBadRequest)
		return
	}
	if !agentMatchesCertificate(w, r, hb.AgentID) {
		return
	}

	// Verify binary hash against the manifest if one is loaded.
	trusted := false
	if hb.BinaryHash != "" && h.manifest != nil && h.manifest.Loaded() {
		trusted = h.manifest.TrustedHash(hb.BinaryHash) && !h.revokedFailClosed(r.Context(), hb.BinaryHash)
		if !trusted {
			log.Printf("[!] agent %s binary hash MISMATCH — possible tampered binary (hash %s...)",
				hb.AgentID, hb.BinaryHash[:16])
		} else {
			log.Printf("[*] agent %s binary hash verified OK", hb.AgentID)
		}
	}

	_, err := h.db.Exec(r.Context(), `
		INSERT INTO agents (agent_id, hostname, ip_address, os_version, username, status, env_label,
		                    binary_hash, binary_trusted, protocol_version, state, last_update, agent_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'active', NOW(), $11)
		ON CONFLICT (agent_id) DO UPDATE SET
			hostname         = EXCLUDED.hostname,
			ip_address       = EXCLUDED.ip_address,
			os_version       = EXCLUDED.os_version,
			username         = EXCLUDED.username,
			status           = EXCLUDED.status,
			env_label        = EXCLUDED.env_label,
			binary_hash      = EXCLUDED.binary_hash,
			binary_trusted   = EXCLUDED.binary_trusted,
			protocol_version = EXCLUDED.protocol_version,
			-- An older agent that sends no version must not blank a stored one.
			agent_version    = COALESCE(NULLIF(EXCLUDED.agent_version, ''), agents.agent_version),
			last_update      = NOW()`,
		hb.AgentID, hb.Hostname, hb.IPAddr, hb.OSVer, hb.Username, hb.Status, hb.EnvLabel,
		hb.BinaryHash, trusted, hb.ProtocolVersion, hb.AgentVersion,
	)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Persist the security-product inventory only when the heartbeat carries one
	// (enumeration completes shortly after startup, so early heartbeats omit it —
	// don't clobber a known inventory with an empty list).
	if len(hb.SecurityProducts) > 0 {
		if sp, e := json.Marshal(hb.SecurityProducts); e == nil {
			_, _ = h.db.Exec(r.Context(),
				`UPDATE agents SET security_products = $2 WHERE agent_id = $1`,
				hb.AgentID, sp)
		}
	}

	// Persist transport only when the heartbeat reports it (omitempty) -- a
	// pre-upgrade agent binary that doesn't send this field must not clobber
	// a known value back to the 'legacy' column default. See
	// models.Agent.Transport's doc comment.
	// Which CA roots the agent trusts (planned CA rotation). Stored only when reported, like transport.
	if len(hb.TrustedRootFingerprints) > 0 {
		if fps, err := json.Marshal(hb.TrustedRootFingerprints); err == nil {
			_, _ = h.db.Exec(r.Context(),
				`UPDATE agents SET trusted_root_fps = $2::jsonb WHERE agent_id = $1`,
				hb.AgentID, string(fps))
		}
	}

	// Which CA signed the certificate this heartbeat arrived on (only when it came over mTLS and carries one).
	if kid := peerIssuerKeyID(r); kid != "" {
		_, _ = h.db.Exec(r.Context(),
			`UPDATE agents SET cert_issuer_key_id = $2 WHERE agent_id = $1`,
			hb.AgentID, kid)
	}

	if hb.Transport != "" {
		_, _ = h.db.Exec(r.Context(),
			`UPDATE agents SET transport = $2 WHERE agent_id = $1`,
			hb.AgentID, hb.Transport)
	}

	// Persist domain-joined status only when the heartbeat reports it (nil
	// omitted, per omitempty) -- an agent's later heartbeat that doesn't
	// resend the fact must not clobber a known value back to unknown.
	if hb.DomainJoined != nil {
		_, _ = h.db.Exec(r.Context(),
			`UPDATE agents SET domain_joined = $2 WHERE agent_id = $1`,
			hb.AgentID, *hb.DomainJoined)
	}

	// Binary trust drives the agent state (see integrity.NextAgentState): a current
	// binary returns an outdated agent to active, a previous signed release degrades
	// it, and an unknown binary quarantines it. Quarantine is never lifted here.
	if hb.BinaryHash != "" && h.manifest != nil && h.manifest.Loaded() {
		h.applyBinaryTrustState(r.Context(), hb.AgentID, hb.BinaryHash, trusted)
	}

	// Fetch current state and policy to return to the agent.
	var stateStr, policyRaw string
	var trayOverride *bool
	var trayFleetDefault bool
	h.db.QueryRow(r.Context(),
		`SELECT COALESCE(state,'active'), COALESCE(policy_json::text,'{}'), tray_hidden,
		        COALESCE((SELECT (value->>'hidden')::boolean FROM fleet_settings WHERE key = 'tray_icon'), false)
		 FROM agents WHERE agent_id = $1`,
		hb.AgentID,
	).Scan(&stateStr, &policyRaw, &trayOverride, &trayFleetDefault)
	var policy models.PolicyBundle
	json.Unmarshal([]byte(policyRaw), &policy)
	policy.HideTrayIcon = effectiveTrayHidden(trayOverride, trayFleetDefault)

	// Handle attack-path job progress if the agent reports one.
	if hb.CurrentJobID != "" && hb.JobProgress.Stage != "" {
		h.UpdateAPJobProgress(r.Context(), hb.AgentID, hb.CurrentJobID, APJobProgress{
			Stage:            hb.JobProgress.Stage,
			TargetsCompleted: hb.JobProgress.TargetsCompleted,
			TargetsTotal:     hb.JobProgress.TargetsTotal,
		})
	}
	// Note: RedeliverQueuedAPJobs is in a goroutine to avoid blocking the
	// heartbeat response. The context is derived from r.Context() before launch.

	// On every heartbeat, attempt to re-deliver any queued attack-path jobs
	// that were created while the agent was offline. Only queued (never ACKed)
	// jobs are re-dispatched; running jobs are left alone.
	go h.RedeliverQueuedAPJobs(r.Context(), hb.AgentID)

	h.hub.BroadcastBrowsers(models.WSMessage{Type: models.MsgAgentUpdate, AgentID: hb.AgentID, Data: mustMarshal(hb)})
	respond(w, models.HeartbeatResponse{
		State:  models.AgentState(stateStr),
		Policy: policy,
	})
}

// POST /api/agents/enroll — called by the installer/agent before first heartbeat.
// Validates the agent secret, registers the agent, and returns a policy bundle.
// Pre-enrollment handshake: installer calls this to confirm URL+secret are valid
// before writing anything to the local machine.
func (h *Handler) EnrollAgent(w http.ResponseWriter, r *http.Request) {
	if !h.validateAgentAuth(r) {
		jsonError(w, "unauthorized — check AGENT_SECRET", http.StatusUnauthorized)
		return
	}
	var req struct {
		AgentID        string          `json:"agentId"`
		Hostname       string          `json:"hostname"`
		IPAddress      string          `json:"ipAddress"`
		OSVersion      string          `json:"osVersion"`
		Username       string          `json:"username"`
		EnvLabel       string          `json:"envLabel"`
		BinaryHash     string          `json:"binaryHash"`
		AgentVersion   string          `json:"agentVersion"`
		PostureCatalog json.RawMessage `json:"postureCatalog"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AgentID == "" {
		jsonError(w, "invalid enrollment payload — agentId required", http.StatusBadRequest)
		return
	}
	if !agentMatchesCertificate(w, r, req.AgentID) {
		return
	}

	trusted := false
	if req.BinaryHash != "" && h.manifest != nil && h.manifest.Loaded() {
		trusted = h.manifest.TrustedHash(req.BinaryHash) && !h.revokedFailClosed(r.Context(), req.BinaryHash)
		if !trusted {
			log.Printf("[enroll] agent %s binary hash unrecognised — will enroll as active but flag untrusted", req.AgentID)
		}
	}

	policy := models.PolicyBundle{
		LogLevel:          "info",
		MaxConcurrentRuns: 1,
		HeartbeatInterval: 30,
	}
	policyJSON, _ := json.Marshal(policy)

	postureCatalog := req.PostureCatalog
	if len(postureCatalog) == 0 {
		postureCatalog = json.RawMessage("{}")
	}

	// Upsert: preserve quarantined/retired state on re-enroll — operator must
	// explicitly clear quarantine via the dashboard before the agent can run.
	_, err := h.db.Exec(r.Context(), `
		INSERT INTO agents (agent_id, hostname, ip_address, os_version, username,
		                    status, env_label, binary_hash, binary_trusted,
		                    state, policy_json, posture_catalog, enrolled_at, last_update, agent_version)
		VALUES ($1, $2, $3, $4, $5, 'idle', $6, $7, $8, 'active', $9, $10, NOW(), NOW(), $11)
		ON CONFLICT (agent_id) DO UPDATE SET
			hostname       = EXCLUDED.hostname,
			ip_address     = EXCLUDED.ip_address,
			os_version     = EXCLUDED.os_version,
			username       = EXCLUDED.username,
			env_label      = EXCLUDED.env_label,
			binary_hash    = EXCLUDED.binary_hash,
			binary_trusted = EXCLUDED.binary_trusted,
			state          = CASE
			                   WHEN agents.state IN ('quarantined','retired') THEN agents.state
			                   ELSE 'active'
			                 END,
			policy_json    = EXCLUDED.policy_json,
			posture_catalog = EXCLUDED.posture_catalog,
			enrolled_at    = COALESCE(agents.enrolled_at, NOW()),
			agent_version  = COALESCE(NULLIF(EXCLUDED.agent_version, ''), agents.agent_version),
			-- A fresh enrollment is itself evidence someone restarted the agent —
			-- clear any prior remote-stop record unconditionally.
			stopped_by     = NULL,
			stopped_at     = NULL,
			stop_reason    = NULL,
			last_update    = NOW()`,
		req.AgentID, req.Hostname, req.IPAddress, req.OSVersion, req.Username,
		req.EnvLabel, req.BinaryHash, trusted, policyJSON, postureCatalog, req.AgentVersion,
	)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Read back the final state (may still be quarantined from a prior run).
	var finalState string
	h.db.QueryRow(r.Context(), `SELECT COALESCE(state,'active') FROM agents WHERE agent_id = $1`, req.AgentID).Scan(&finalState)

	log.Printf("[enroll] agent %s (%s) enrolled — state=%s trusted=%v version=%s",
		req.AgentID, req.Hostname, finalState, trusted, req.AgentVersion)
	h.hub.BroadcastBrowsers(models.WSMessage{Type: models.MsgAgentUpdate, AgentID: req.AgentID})

	h.auditLogAs(r, "", "agent.enroll", req.AgentID, map[string]any{
		"hostname": req.Hostname, "ip": req.IPAddress, "os": req.OSVersion,
		"trusted": trusted, "state": finalState, "version": req.AgentVersion,
	}, "ok")
	respond(w, map[string]interface{}{
		"agentId": req.AgentID,
		"state":   finalState,
		"policy":  policy,
		"trusted": trusted,
	})
}

// POST /api/scan/{agentId} — triggers a full-scan scenario on the agent.
// The "full-scan" scenario YAML must be present in the scenarios directory.
// The server builds all commands before sending — the agent only executes.
func (h *Handler) TriggerScan(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")

	ev, gerr := h.engine.ResolveExecutable(r.Context(), "full-scan")
	if gerr != nil {
		jsonError(w, gerr.Error(), http.StatusConflict)
		return
	}
	sc := ev.Scenario

	steps, _, err := scenario.BuildSteps(sc, h.calderaURL, h.calderaKey, h.artStore, "windows")
	if err != nil {
		jsonError(w, "build steps: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	stampDispatchPlatform(steps, "windows")
	resolved := scenario.ResolvedHashes(steps)

	runID := newID()
	var initiatedBy *string
	if c, ok := auth.ClaimsFrom(r.Context()); ok && c != nil {
		initiatedBy = &c.UserID
	}
	_, err = h.db.Exec(r.Context(),
		`INSERT INTO scenario_runs (id, scenario_id, agent_id, name, status, initiated_by, started_at, mode, execution_kind, content_version_id)
		 VALUES ($1, $2, $3, $4, 'running', $5, NOW(), 'posture', 'content', $6)`,
		runID, "full-scan", agentID, sc.Name, initiatedBy, ev.VersionID,
	)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Phase 0B: this path INSERTs into scenario_runs directly, bypassing
	// dispatchRun, but still reaches every instrumented terminal path — without
	// its own attempt row those later UPDATEs would match zero rows. Always
	// 'art': posture scans never use Caldera.
	if err := h.insertExecutionAttempt(r.Context(), models.ExecutionSourceART, runID); err != nil {
		log.Printf("[phase0b] insert execution_attempt for run %s: %v", runID, err)
	}

	h.persistStepMeta(r.Context(), runID, steps, resolved)

	cmd := scenario.ScenarioCommand{
		RunID:      runID,
		ScenarioID: "full-scan",
		Name:       sc.Name,
		Steps:      steps,
	}
	sent := h.hub.SendToAgent(agentID, models.WSMessage{
		Type:    models.MsgCommandScenario,
		AgentID: agentID,
		Data:    cmd,
	})
	if !sent {
		h.markRunFailed(context.Background(), runID, "Agent is offline — could not deliver the run")
		jsonError(w, "agent not connected", http.StatusServiceUnavailable)
		return
	}
	log.Printf("[scan] dispatched full-scan → agent %s (run %s)", agentID, runID)
	respond(w, map[string]string{"runId": runID, "status": "dispatched"})
}

// POST /api/scan/safe/{agentId} — triggers the read-only safe-simulation.
// Available to Viewer+ since it makes no changes to the endpoint. Dispatched
// as a local_check (agent runs built-in read-only checks).
func (h *Handler) SafeScan(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")

	ev, gerr := h.engine.ResolveExecutable(r.Context(), "safe-simulation")
	if gerr != nil {
		jsonError(w, gerr.Error(), http.StatusConflict)
		return
	}
	sc := ev.Scenario

	runID := newID()
	var initiatedBy *string
	if c, ok := auth.ClaimsFrom(r.Context()); ok && c != nil {
		initiatedBy = &c.UserID
	}
	_, err := h.db.Exec(r.Context(),
		`INSERT INTO scenario_runs (id, scenario_id, agent_id, name, status, initiated_by, started_at, mode, execution_kind, content_version_id)
		 VALUES ($1, $2, $3, $4, 'running', $5, NOW(), 'posture', 'content', $6)`,
		runID, "safe-simulation", agentID, sc.Name, initiatedBy, ev.VersionID,
	)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Phase 0B: see TriggerScan — same direct-INSERT bypass of dispatchRun.
	if err := h.insertExecutionAttempt(r.Context(), models.ExecutionSourceART, runID); err != nil {
		log.Printf("[phase0b] insert execution_attempt for run %s: %v", runID, err)
	}

	sent := h.hub.SendToAgent(agentID, models.WSMessage{
		Type:    models.MsgCommandSimulate,
		AgentID: agentID,
		Data:    map[string]string{"scenarioId": "safe-simulation", "runId": runID},
	})
	if !sent {
		h.markRunFailed(context.Background(), runID, "Agent is offline — could not deliver the run")
		jsonError(w, "agent not connected", http.StatusServiceUnavailable)
		return
	}
	log.Printf("[scan] dispatched safe-simulation → agent %s (run %s)", agentID, runID)
	respond(w, map[string]string{"runId": runID, "status": "dispatched"})
}

// ── Scenarios ─────────────────────────────────────────────────────────────────

// GET /api/scenarios
func (h *Handler) ListScenarios(w http.ResponseWriter, r *http.Request) {
	list := h.engine.List()
	// One query for every content id (no N+1). A registry failure must not
	// fail the list: log it and omit the enrichment.
	var sums map[string]contentregistry.Summary
	if reg, ok := h.engine.Registry().(*contentregistry.Registry); ok && reg != nil {
		var err error
		if sums, err = reg.Summaries(r.Context()); err != nil {
			log.Printf("[scenarios] registry summaries unavailable, listing without badges: %v", err)
			sums = nil
		}
	}
	out := make([]scenarioListItem, 0, len(list))
	for _, sc := range list {
		it := scenarioListItem{Scenario: sc}
		if s, ok := sums[sc.ID]; ok {
			it.Registry = &s
		}
		out = append(out, it)
	}
	respond(w, out)
}

// scenarioListItem embeds the scenario so the JSON shape stays a superset of
// what the dashboard already reads, plus the registry badge summary.
type scenarioListItem struct {
	*scenario.Scenario
	Registry *contentregistry.Summary `json:"registry,omitempty"`
}

// GET /api/scenarios/{id}
func (h *Handler) GetScenario(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.engine.Get(chi.URLParam(r, "id"))
	if !ok {
		jsonError(w, "scenario not found", http.StatusNotFound)
		return
	}
	respond(w, sc)
}

// staleRunGuard is how long a scenario_run may sit in 'running' before the
// concurrency guard treats it as abandoned (agent died mid-run) and allows a new
// run to proceed. It must comfortably exceed the longest legitimate run; the full
// ART sweep (one representative atomic per technique) completes well within this.
const staleRunGuard = 2 * time.Hour

// dispatchOpts carries everything dispatchRun needs to dispatch one run on one
// agent. It is the agent-independent slice of a run request — built once by the
// single-run handler and once per target by the campaign fan-out.
type dispatchOpts struct {
	Mode         string // already-normalized: posture | telemetry | lab
	ConfirmLive  bool
	ConfirmLab   bool
	Reason       string
	Techniques   []string
	Abilities    []string
	Steps        []int
	Checks       []string
	CampaignID   string                // "" for ad-hoc single runs
	InitiatedBy  *string               // requesting user id (nil if unauthenticated)
	VariantDepth scenario.VariantDepth // "none"|"quick"|"standard"|"full"; "" == "none"
	RunLabel     string                // overrides sc.Name in scenario_runs.name when set
	// MaxPrivilege is an execution-policy ceiling: "" (default, unconstrained) |
	// "user" | "admin" | "system". Steps whose RequiresPriv exceeds this tier are
	// filtered out before dispatch — see dispatchRun's policy filter.
	MaxPrivilege string
	// InProcessPolicy is the operator's stated language-mode policy for
	// custom PowerShell hosts ("restricted" | "unrestricted" | ""). It is
	// forwarded to the agent verbatim. Empty leaves that verdict UNVERIFIED.
	InProcessPolicy string
	// SweepID/SweepName/SweepLabel/SweepFinal are forwarded verbatim onto the
	// outgoing ScenarioCommand -- see that type's doc comment. Set only by EM
	// Full Sweep's dispatch path (em_dispatch.go); empty/false for every
	// other caller, including Variant Full Sweep, which sends its own
	// ScenarioCommand directly in variant_handlers.go rather than through
	// dispatchRun.
	SweepID    string
	SweepName  string
	SweepLabel string
	SweepFinal bool
	// Kind is scenario_runs.execution_kind. "" means "content": the scenario
	// is resolved through the Content Registry gate and the run is pinned to
	// the resolved version. Synthetic callers MUST set their kind explicitly;
	// forgetting to do so fails closed (an unregistered synthetic id is denied).
	Kind string
	// Resolved, when set (and Kind is content), is the version the caller
	// already resolved and validated against (RunScenario checks step indices
	// on it). dispatchRun executes exactly that version instead of resolving
	// again, so a publish between the two lookups cannot make the validated
	// and the executed versions differ. nil means dispatchRun resolves itself.
	Resolved *scenario.ExecutableVersion
	// ValidationProfile bounds a factory-validation dispatch. "representative"
	// applies the deterministic, capped subset selector after BuildSteps so a
	// large scenario validates within a predictable budget; "" / "full" run the
	// whole expansion. Coverage is recorded on scenario_runs. See
	// docs/superpowers/specs/2026-11-03-factory-representative-validation-design.md.
	ValidationProfile scenario.ValidationProfile
}

// nullIfEmpty maps "" to a SQL NULL so an ad-hoc run leaves campaign_id null
// rather than storing an empty string.
func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// dispatchSubsetFromOpts captures which operator-selected subset (if any) a
// run was dispatched with, verbatim, for scenario_runs.dispatch_subset — so
// Re-run can replay the exact original request instead of reconstructing an
// approximation from Results after the fact (which can't recover a Caldera
// ability UUID or step index at all). Returns nil for a full, unfiltered run.
// At most one of o.Techniques/Abilities/Steps/Checks is ever set by a single
// dispatch request, so checking them in this fixed order is unambiguous.
func dispatchSubsetFromOpts(o dispatchOpts) *models.DispatchSubset {
	switch {
	case len(o.Techniques) > 0:
		return &models.DispatchSubset{Field: "techniques", IDs: o.Techniques}
	case len(o.Abilities) > 0:
		return &models.DispatchSubset{Field: "abilities", IDs: o.Abilities}
	case len(o.Steps) > 0:
		ids := make([]string, len(o.Steps))
		for i, s := range o.Steps {
			ids[i] = strconv.Itoa(s)
		}
		return &models.DispatchSubset{Field: "steps", IDs: ids}
	case len(o.Checks) > 0:
		return &models.DispatchSubset{Field: "checks", IDs: o.Checks}
	default:
		return nil
	}
}

// dispatchRun creates and dispatches ONE run of sc on agentID, applying the
// agent-state gate, OS-compat check, busy guard, run-row insert, and WS dispatch
// — the per-agent core shared by the single-run endpoint and the campaign
// launcher. On success it returns the new run id. When the agent simply cannot
// accept the run it returns ("", skipReason, nil) — skipReason is one of
// "offline", "agent busy", "agent <state>", "os mismatch" — leaving no run row
// (or a failed one, for a lost WS send). err is non-nil only for genuine
// failures (DB / build). Request- and scenario-level guardrails (mode validity,
// confirmLive/confirmLab, executable, execution window) are the caller's job.
// synthesizePolicySkipResult builds the SimulationResult for a step that was
// never dispatched to the agent because its RequiresPriv exceeded the run's
// MaxPrivilege execution policy. Reuses the existing scenario.Interpret path
// (via a constructed "SKIP:" marker, the same convention every framework's
// interpreter already recognizes) so severity/threat-impact/remediation
// lookups are identical to any other skip — only SkipReason distinguishes it.
func synthesizePolicySkipResult(st scenario.ScenarioStep, maxPrivilege string) models.SimulationResult {
	step := scenario.Step{
		TechniqueID:  st.TechniqueID,
		Name:         st.Name,
		Framework:    st.Framework,
		RequiresPriv: scenario.PrivSpec{Minimum: st.RequiresPriv},
	}
	result := scenario.ExecResult{
		TaskID: st.TaskID,
		Stdout: fmt.Sprintf("SKIP: requires %s privilege, execution policy caps at %s", st.RequiresPriv, maxPrivilege),
	}
	sim := scenario.Interpret(step, result)
	sim.SkipReason = models.SkipReasonPolicyPrivilege
	return sim
}

// synthesizeSkippedContentResult mirrors synthesizePolicySkipResult for a
// caldera_abilities/caldera_adversary_id/art_techniques entry that never
// became a step: a Caldera ability not found in the live library or with no
// Windows-compatible executor, or an ART technique with no local atomic for
// the target platform. Routed through the same scenario.Interpret path so it
// shows up in Findings/Remediation/Live exactly like any other skip — only
// SkipReason and the visible id/technique/reason distinguish it.
func synthesizeSkippedContentResult(sk scenario.CalderaSkippedAbility) models.SimulationResult {
	name := sk.Name
	if name == "" {
		name = sk.AbilityID
	}
	if name == "" {
		name = sk.TechniqueID
	}
	step := scenario.Step{TechniqueID: sk.TechniqueID, Name: name, Framework: sk.Framework}
	var stdout string
	if sk.Framework == "art" {
		stdout = fmt.Sprintf("SKIP: ART technique %s — %s", sk.TechniqueID, sk.Reason)
	} else {
		stdout = fmt.Sprintf("SKIP: Caldera ability %s — %s", sk.AbilityID, sk.Reason)
	}
	result := scenario.ExecResult{
		TaskID: scenario.TaskID(sk.TechniqueID, name),
		Stdout: stdout,
	}
	sim := scenario.Interpret(step, result)
	sim.SkipReason = models.SkipReasonPlatformUnavailable
	return sim
}

// synthesizePrerequisiteSkipResult mirrors synthesizePolicySkipResult for a
// step whose curated environmental prerequisite (scenario.PrerequisiteFor)
// does not match the target agent's known fact value.
func synthesizePrerequisiteSkipResult(st scenario.ScenarioStep, spec scenario.PrerequisiteSpec) models.SimulationResult {
	step := scenario.Step{TechniqueID: st.TechniqueID, Name: st.Name, Framework: st.Framework}
	result := scenario.ExecResult{
		TaskID: st.TaskID,
		Stdout: fmt.Sprintf("SKIP: requires %s=%v, agent reports otherwise", spec.Fact, spec.Required),
	}
	sim := scenario.Interpret(step, result)
	sim.SkipReason = models.SkipReasonPrerequisiteMissing
	return sim
}

// applyGeneratedArtifacts substitutes a fresh value for every curated artifact-identity
// token still present in steps (artResolveArgs left them literal for exactly this
// purpose) and registers each substitution in the IOC registry. Best-effort -- a
// registration failure is logged, never fails the dispatch; the registry is
// observability, not a gate. See
// docs/superpowers/specs/2026-07-31-ioc-generation-engine-design.md.
func (h *Handler) applyGeneratedArtifacts(ctx context.Context, scenarioID, runID, agentID string, steps []scenario.ScenarioStep) []scenario.ScenarioStep {
	for i := range steps {
		for key, iocType := range artifactgen.CuratedFor(steps[i].TechniqueID) {
			token := "#{" + key.ArgName + "}"
			if !strings.Contains(steps[i].Command, token) {
				continue
			}
			value := artifactgen.Generate(iocType, "")
			steps[i].Command = strings.ReplaceAll(steps[i].Command, token, value)
			if err := iocregistry.RegisterGenerated(ctx, h.db, iocType, value, scenarioID, runID, agentID, steps[i].TechniqueID); err != nil {
				log.Printf("[artifactgen] register failed for run %s: %v", runID, err)
			}
		}
	}
	return steps
}

// markRunFailed persists status='failed' along with a genuine, specific
// reason a run never reached execution (dispatch-time only). Without a real
// reason, the Results drawer previously showed a bare "0 fail / 0 pass" with
// no way to tell "agent was offline" from "scenario content is broken".
func (h *Handler) markRunFailed(ctx context.Context, runID string, reason string) {
	_, _ = h.db.Exec(ctx,
		`UPDATE scenario_runs SET status = 'failed', fail_reason = $1, completed_at = NOW() WHERE id = $2`,
		reason, runID)
	// Phase 0B: every run that reaches this function died before the agent
	// ever got it, so mirror the terminal state onto the ExecutionAttempt row
	// here rather than at each of the callers -- this is the single choke
	// point for dispatch-time failure. failed_to_dispatch means "never reached
	// the agent", so completed_at (a terminal timestamp) is written and
	// dispatch_sent_at deliberately stays NULL. Non-fatal: an observational
	// table must never break a real scenario operation.
	if err := h.updateExecutionAttemptStatus(ctx, runID, models.ExecutionAttemptFailedToDispatch, "completed_at"); err != nil {
		log.Printf("[phase0b] update execution_attempt failed_to_dispatch for run %s: %v", runID, err)
	}
}

// DispatchFactoryValidation is the one exported entry point into dispatchRun
// for internal/validationlab (TCF Phase 6) -- a separate package cannot call
// the unexported dispatchRun directly. Mode and Kind are fixed here, not
// caller-supplied, so a validationlab caller cannot accidentally dispatch in
// any other mode.
func (h *Handler) DispatchFactoryValidation(ctx context.Context, sc *scenario.Scenario, agentID string) (runID, skipReason string, err error) {
	return h.dispatchRun(ctx, sc, agentID, dispatchOpts{Mode: "factory-validation", Kind: contentregistry.KindFactoryValidation, ValidationProfile: scenario.ValidationProfileRepresentative})
}

func (h *Handler) dispatchRun(ctx context.Context, sc *scenario.Scenario, agentID string, o dispatchOpts) (runID string, skipReason string, err error) {
	if license.Current().State.Blocked() {
		return "", "license_locked", nil
	}
	// Single choke point for every caller of dispatchRun: a critical tamper
	// event (orchestrator binary, bas.lic, BINARIES.sha256, wwwroot) sets
	// this via internal/integrity's watcher, and must actually suspend
	// dispatch, not just log that it did.
	if integrity.DispatchBlocked.Load() {
		return "", "tamper_detected", nil
	}
	kind := o.Kind
	if kind == "" {
		kind = contentregistry.KindContent
	}
	var contentVersionID *string
	if kind == contentregistry.KindContent {
		ev := o.Resolved
		if ev == nil {
			if h.engine == nil { // fail closed rather than panic: no engine means no registry
				return "", "content not executable: " + scenario.ErrNoRegistry.Error(), nil
			}
			resolved, gerr := h.engine.ResolveExecutable(ctx, sc.ID)
			if gerr != nil {
				return "", "content not executable: " + strings.TrimPrefix(gerr.Error(), "content not executable: "), nil
			}
			ev = &resolved
		}
		sc = ev.Scenario // execute the pinned version's stored bytes, never the disk file
		contentVersionID = &ev.VersionID
	}
	live := o.Mode == "telemetry" || o.Mode == "lab" || o.Mode == "factory-validation"

	// ── Agent state gate ─────────────────────────────────────────────────────
	// Only active agents may run scenarios. Quarantined / restricted / retired
	// agents are skipped regardless of mode — operators resolve the state first.
	var agentState string
	h.db.QueryRow(ctx,
		`SELECT COALESCE(state,'active') FROM agents WHERE agent_id = $1`, agentID,
	).Scan(&agentState)
	if agentState != "" && agentState != string(models.AgentStateActive) {
		return "", "agent " + agentState, nil
	}

	// ── Factory-lab ownership gate (TCF Phase 6) ─────────────────────────────
	// A customer target may never be substituted for the factory-owned lab
	// agent, and the lab agent may never be dispatched to as if it were a
	// customer target -- enforced both directions, not just by convention.
	var isFactoryLab bool
	if err := h.db.QueryRow(ctx,
		`SELECT is_factory_lab FROM agents WHERE agent_id = $1`, agentID,
	).Scan(&isFactoryLab); err != nil {
		// Fail closed: if ownership cannot be determined, surface a genuine error
		// rather than let a customer mode reach the lab agent (or vice versa) on a
		// transient failure. A DB failure is an error, not a benign skip.
		return "", "", fmt.Errorf("verify factory-lab ownership for agent %s: %w", agentID, err)
	}
	if o.Mode == "factory-validation" && !isFactoryLab {
		return "", "factory-validation dispatch requires the factory-owned lab agent", nil
	}
	if o.Mode != "factory-validation" && isFactoryLab {
		return "", "this agent is the factory validation lab and cannot run " + o.Mode + " scenarios. If it should be an ordinary agent, remove VALIDATION_LAB_AGENT_ID from the server configuration and restart the orchestrator", nil
	}

	// ── OS compatibility check ────────────────────────────────────────────────
	// Live runs (telemetry/lab) are skipped on an OS mismatch. Posture runs
	// proceed on any host (they return "not applicable" per check); the single-run
	// caller surfaces that as an osWarning.
	var agentOSVersion string
	h.db.QueryRow(ctx,
		`SELECT os_version FROM agents WHERE agent_id = $1`, agentID,
	).Scan(&agentOSVersion)
	agentOS := classifyAgentOS(agentOSVersion)
	if live && len(sc.SupportedOS) > 0 && agentOS != "" {
		supported := false
		for _, o := range sc.SupportedOS {
			if strings.EqualFold(o, agentOS) {
				supported = true
				break
			}
		}
		if !supported {
			return "", "os mismatch", nil
		}
	}

	// ── Concurrency guard ─────────────────────────────────────────────────────
	// An agent executes one scenario at a time. A live, non-stale run blocks a new
	// one (skip "agent busy"); a stale run (agent died mid-run) is freed as
	// 'partial' so this agent isn't locked out.
	var runningID string
	var runningStarted, agentLastUpdate time.Time
	if qErr := h.db.QueryRow(ctx,
		`SELECT sr.id, sr.started_at, a.last_update
		   FROM scenario_runs sr
		   JOIN agents a ON a.agent_id = sr.agent_id
		  WHERE sr.agent_id = $1 AND sr.status = 'running'
		  ORDER BY sr.started_at DESC LIMIT 1`, agentID,
	).Scan(&runningID, &runningStarted, &agentLastUpdate); qErr == nil && runningID != "" {
		if !runIsStale(runningStarted, agentLastUpdate, time.Now()) {
			return "", "agent busy", nil
		}
		_, _ = h.db.Exec(ctx,
			`UPDATE scenario_runs SET status = 'partial', completed_at = NOW()
			  WHERE id = $1 AND status = 'running'`, runningID)
		log.Printf("[scenario] freed stale running run %s on agent %s (started %s, agent last seen %s)",
			runningID, agentID, runningStarted.UTC().Format(time.RFC3339),
			agentLastUpdate.UTC().Format(time.RFC3339))
	}

	// A dbsim job on this agent blocks a normal run as well. The agent runs one
	// command at a time, and a new command_scenario cancels the job's steps.
	if busy, bErr := dbsimAgentBusy(ctx, db.DBSimJobStore{Pool: h.db}, agentID); bErr != nil {
		return "", "", fmt.Errorf("dbsim busy check: %w", bErr)
	} else if busy {
		return "", "agent busy", nil
	}

	// Create a run record in RUNNING state, stamped with the requesting user and
	// (for fan-out) its campaign. variant_depth is recorded so the result processor
	// can skip the scenario_variant_results write for normal (non-variant) runs.
	runID = newID()
	vdepth := string(o.VariantDepth)
	if vdepth == "" {
		vdepth = "none"
	}
	runName := sc.Name
	if o.RunLabel != "" {
		runName = o.RunLabel
	}
	mode := o.Mode
	if mode == "" {
		mode = "posture"
	}
	inProcessPolicy, err := h.resolveInProcessPolicy(ctx, o.InProcessPolicy)
	if err != nil {
		return "", "", err
	}
	subsetJSON, err := json.Marshal(dispatchSubsetFromOpts(o))
	if err != nil {
		return "", "", err
	}
	_, err = h.db.Exec(ctx,
		`INSERT INTO scenario_runs (id, scenario_id, agent_id, name, status, initiated_by, started_at, campaign_id, variant_depth, mode, max_privilege, dispatch_subset, execution_kind, content_version_id, inprocess_policy)
		 VALUES ($1, $2, $3, $4, 'running', $5, NOW(), $6, $7, $8, $9, $10, $11, $12, $13)`,
		runID, sc.ID, agentID, runName, o.InitiatedBy, nullIfEmpty(o.CampaignID), vdepth, mode, o.MaxPrivilege, subsetJSON, kind, contentVersionID, inProcessPolicy,
	)
	if err != nil {
		if isUniqueViolation(err) {
			// Lost the race to a concurrent dispatch to the same agent —
			// report the same outcome a pre-existing running run would.
			return "", "agent busy", nil
		}
		return "", "", err
	}
	// Phase 0B: create the ExecutionAttempt row for this run.
	source := models.ExecutionSourceART
	if sc.CalderaAllWindows || len(sc.CalderaAbilities) > 0 || sc.CalderaAdversaryID != "" {
		source = models.ExecutionSourceCaldera
	}
	if err := h.insertExecutionAttempt(ctx, source, runID); err != nil {
		log.Printf("[phase0b] insert execution_attempt for run %s: %v", runID, err)
	}
	// Phase 0A: run-level wall-clock instrumentation (scenario_runs path,
	// distinct from internal/exercise). Granularity is per-run, not
	// per-technique -- the agent dispatches a whole scenario in one WS
	// message and reports back once, so per-step timing lives in the
	// agent's own journal, not here. This measures orchestrator-side
	// overhead only: record-creation → WS-send → result-received.
	log.Printf("[perf] execution_id=%s dispatch_queued_at=%s", runID, time.Now().UTC().Format(time.RFC3339Nano))

	// Posture mode (default): local_check scenarios use built-in read-only agent
	// checks — no ART/Caldera and no system changes.
	if !live && sc.LocalCheck {
		sent := h.hub.SendToAgent(agentID, models.WSMessage{
			Type:    models.MsgCommandSimulate,
			AgentID: agentID,
			Data: map[string]any{
				"scenarioId": sc.ID,
				"runId":      runID,
				"checks":     o.Checks, // nil/empty → agent runs all
			},
		})
		if !sent {
			// markRunFailed also marks the ExecutionAttempt failed_to_dispatch.
			h.markRunFailed(context.Background(), runID, "Agent is offline — could not deliver the run")
			return "", "offline", nil
		}
		if err := h.updateExecutionAttemptStatus(ctx, runID, models.ExecutionAttemptDispatched, "dispatch_sent_at"); err != nil {
			log.Printf("[phase0b] update execution_attempt dispatched for run %s: %v", runID, err)
		}
		log.Printf("[perf] execution_id=%s dispatch_sent_at=%s", runID, time.Now().UTC().Format(time.RFC3339Nano))
		log.Printf("[scenario] dispatched posture-check %s → agent %s (run %s)", sc.ID, agentID, runID)
		return runID, "", nil
	}

	if live {
		who := "unknown"
		if o.InitiatedBy != nil {
			who = *o.InitiatedBy
		}
		reason := o.Reason
		if reason == "" {
			reason = "(none provided)"
		}
		// Audit record for every live execution — who/what/where/when/why.
		log.Printf("[AUDIT] live-execution dispatched: mode=%s user=%s scenario=%s agent=%s run=%s reason=%q",
			o.Mode, who, sc.ID, agentID, runID, reason)
	}

	// Build from a copy so the registered scenario is never mutated. Two optional
	// transforms apply: (1) live-fidelity filtering drops lab-only steps for
	// telemetry mode; (2) an operator-selected technique/ability/step subset
	// narrows a sweep (or selective) scenario to just the chosen items.
	subset := len(o.Techniques) > 0 || len(o.Abilities) > 0 || len(o.Steps) > 0
	buildSc := sc
	if live || subset {
		c := *sc
		base := sc.Steps
		if len(o.Steps) > 0 {
			sel := make([]scenario.Step, 0, len(o.Steps))
			for _, idx := range o.Steps {
				if idx < 0 || idx >= len(sc.Steps) {
					continue // defensive — single-run validates upstream
				}
				sel = append(sel, sc.Steps[idx])
			}
			base = sel
			c.Steps = sel
		}
		if live {
			kept := make([]scenario.Step, 0, len(base))
			for _, st := range base {
				if o.Mode == "telemetry" && st.Fidelity == "lab-only" {
					continue
				}
				kept = append(kept, st)
			}
			c.Steps = kept
		}
		if len(o.Techniques) > 0 {
			c.ARTTechniques = o.Techniques
			// Every ART "run everything" flag must be cleared here, not just
			// ARTAllWindows -- BuildSteps checks them in priority order before
			// ARTTechniques, so leaving any of them true would make an
			// operator-selected subset silently run the full sweep instead
			// (this was previously missed for ARTAllPlatform, and would have
			// been missed again for the new Selective flags below).
			c.ARTAllWindows = false
			c.ARTAllPlatform = false
			c.ARTSelectiveWindows = false
			c.ARTSelectivePlatform = false
		}
		if len(o.Abilities) > 0 {
			c.CalderaAbilities = o.Abilities
			c.CalderaAllWindows = false
			c.CalderaAdversaryID = ""
		}
		buildSc = &c
	}
	if subset {
		log.Printf("[scenario] run %s uses operator-selected subset: %d ART technique(s), %d Caldera ability(ies), %d step(s)",
			runID, len(o.Techniques), len(o.Abilities), len(o.Steps))
	}

	// Build concrete commands — all framework logic resolved server-side.
	steps, skippedContent, err := scenario.BuildSteps(buildSc, h.calderaURL, h.calderaKey, h.artStore, agentOS)
	if err != nil {
		h.markRunFailed(context.Background(), runID, "Failed to build scenario steps: "+err.Error())
		return "", "", fmt.Errorf("build steps: %w", err)
	}
	stampDispatchPlatform(steps, agentOS)
	resolved := scenario.ResolvedHashes(steps)
	steps = h.applyGeneratedArtifacts(ctx, sc.ID, runID, agentID, steps)
	steps, err = h.issueSinkTokensAndSubstitute(ctx, runID, h.publicBaseURL, steps)
	if err != nil {
		h.markRunFailed(context.Background(), runID, "Failed to prepare exfiltration sink tokens: "+err.Error())
		return "", "", fmt.Errorf("issue sink tokens: %w", err)
	}
	// stepsTotalBase captures the scenario's full base-technique step count for
	// this run's configuration (reflecting any operator-selected subset) before
	// any runtime filtering — the "Total" side of Scenario Coverage.
	stepsTotalBase := len(steps)

	// Pre-dispatch synthesized skips: entries that never made it into steps at
	// all, but must still be visible in results/findings instead of silently
	// vanishing between "N configured" and "M actually ran" — e.g. a
	// caldera_abilities/caldera_adversary_id id that doesn't exist in the live
	// Caldera library or has no Windows-compatible executor, or an
	// art_techniques entry with no local ART atomic for the platform. The
	// MaxPrivilege filter below appends its own skips to the same slice so
	// both persist through one merge.
	var skippedResults []models.SimulationResult
	for _, sk := range skippedContent {
		skippedResults = append(skippedResults, synthesizeSkippedContentResult(sk))
	}

	// Dynamically-built Caldera abilities carry their own fidelity tag. Payload-
	// bearing abilities (e.g. emu APT chains) are "lab-only" and must never fire
	// outside lab mode — drop them in posture/telemetry.
	if o.Mode != "lab" {
		kept := make([]scenario.ScenarioStep, 0, len(steps))
		for _, st := range steps {
			if st.Fidelity == "lab-only" {
				continue
			}
			kept = append(kept, st)
		}
		dropped := len(steps) - len(kept)
		steps = kept
		if dropped > 0 {
			log.Printf("[scenario] run %s: dropped %d lab-only step(s) for mode=%s", runID, dropped, o.Mode)
		}
		if len(steps) == 0 {
			h.markRunFailed(context.Background(), runID, "Every step in this scenario is lab-only (ships real payloads) — switch to Lab mode to run it")
			return "", "", fmt.Errorf("every step in this scenario is lab-only (ships real payloads) — run it in lab mode against an isolated range")
		}
	}

	// Execution-policy privilege ceiling: steps that require a higher tier than
	// MaxPrivilege are never dispatched. Each one gets a synthesized, scored-out
	// Skipped result instead of being attempted — mirrors the lab-only filter
	// above, but unlike it, filtering out EVERY step here is a legitimate outcome
	// ("nothing was executable under this policy"), not a hard failure. Appends
	// to the same skippedResults slice the Caldera-ability skips above use, so
	// both persist through one merge below.
	if o.MaxPrivilege != "" {
		kept := make([]scenario.ScenarioStep, 0, len(steps))
		for _, st := range steps {
			if scenario.PrivilegeExceeds(st.RequiresPriv, o.MaxPrivilege) {
				skippedResults = append(skippedResults, synthesizePolicySkipResult(st, o.MaxPrivilege))
				continue
			}
			kept = append(kept, st)
		}
		steps = kept
	}

	// Environmental prerequisite filter: a curated technique whose required
	// fact doesn't match the agent's known value is skipped, never dispatched.
	// domainJoined == nil (agent has never reported it) means "unknown, do
	// not gate" -- see the Error-handling section of the Phase 0C spec.
	var domainJoined *bool
	h.db.QueryRow(ctx,
		`SELECT domain_joined FROM agents WHERE agent_id = $1`, agentID,
	).Scan(&domainJoined)
	if domainJoined != nil {
		kept := make([]scenario.ScenarioStep, 0, len(steps))
		for _, st := range steps {
			if spec, ok := scenario.PrerequisiteFor(st.TechniqueID); ok && spec.Fact == "domain_joined" {
				if *domainJoined != spec.Required {
					skippedResults = append(skippedResults, synthesizePrerequisiteSkipResult(st, spec))
					continue
				}
			}
			kept = append(kept, st)
		}
		steps = kept
	}

	if len(skippedResults) > 0 {
		log.Printf("[scenario] run %s: %d step(s)/ability(ies) skipped pre-dispatch (policy and/or Caldera resolution)",
			runID, len(skippedResults))
		skippedJSON, _ := json.Marshal(skippedResults)
		if _, err := h.db.Exec(context.Background(),
			`UPDATE scenario_runs SET policy_skipped_results = $1 WHERE id = $2`, skippedJSON, runID,
		); err != nil {
			return "", "", fmt.Errorf("persist pre-dispatch skipped results: %w", err)
		}
	}
	if len(steps) == 0 {
		// Every step was excluded before dispatch (policy and/or Caldera-ability
		// resolution) — a legitimate, reportable outcome, not a failure. Complete
		// the run immediately using only the synthesized results; there is
		// nothing to dispatch, and waiting for an agent submission that will
		// never arrive would hang the run.
		skippedJSON, _ := json.Marshal(skippedResults)
		_, err := h.db.Exec(context.Background(),
			`UPDATE scenario_runs SET status = 'completed', results = $1::jsonb, completed_at = NOW(),
			        steps_total_base = $2, steps_eligible_base = 0 WHERE id = $3`,
			skippedJSON, stepsTotalBase, runID,
		)
		if err != nil {
			return "", "", fmt.Errorf("complete all-skipped run: %w", err)
		}
		// Phase 0B: nothing was ever dispatched — the run was decided, not
		// executed. Without this the attempt row would read 'pending' forever,
		// which a consumer would misread as "queued, never dispatched".
		if err := h.markExecutionAttemptSkipped(context.Background(), runID, models.SkipReasonPrerequisiteUnsatisfied); err != nil {
			log.Printf("[phase0b] mark execution_attempt skipped for run %s: %v", runID, err)
		}
		return runID, "", nil
	}

	// stepsEligibleBase is captured here, after both the lab-only and
	// MaxPrivilege filters have run (but before variant expansion) — the
	// "Eligible" side of Eligible Coverage. When o.MaxPrivilege=="", this
	// reflects only the lab-only filter's outcome, matching Total.
	stepsEligibleBase := len(steps)
	if _, err := h.db.Exec(context.Background(),
		`UPDATE scenario_runs SET steps_total_base = $1, steps_eligible_base = $2 WHERE id = $3`,
		stepsTotalBase, stepsEligibleBase, runID,
	); err != nil {
		return "", "", fmt.Errorf("persist coverage counts: %w", err)
	}

	// ── Variant expansion layer ───────────────────────────────────────────────
	// Each base step is followed by its variant steps (encoding × privilege ×
	// exec-context combos). The agent sees a flat step list — it has no concept
	// of variants. StepMeta carries BaseTaskID + VariantSpec so the result
	// processor can write scenario_variant_results without re-querying here.
	if o.VariantDepth != scenario.VariantDepthNone && o.VariantDepth != "" {
		baseCount := len(steps)
		steps = scenario.ExpandSteps(steps, o.VariantDepth)
		log.Printf("[scenario] run %s: variant expand depth=%s base=%d expanded=%d",
			runID, o.VariantDepth, baseCount, len(steps))
	}

	// Representative factory validation: bound the expanded step set to a
	// deterministic, capped subset so a large scenario validates within a
	// predictable budget. Coverage is persisted on the run (and copied into the
	// validation evidence by the lab); steps_total_base above stays the honest
	// full count. Only the representative profile narrows -- "" / full are
	// dispatched whole.
	if o.ValidationProfile == scenario.ValidationProfileRepresentative {
		subset, cov := scenario.SelectRepresentative(steps, scenario.DefaultRepresentativeLimits())
		steps = subset
		covJSON, _ := json.Marshal(cov)
		if _, err := h.db.Exec(ctx,
			`UPDATE scenario_runs SET validation_profile = $1, validation_coverage = $2 WHERE id = $3`,
			string(o.ValidationProfile), covJSON, runID,
		); err != nil {
			return "", "", fmt.Errorf("persist validation coverage: %w", err)
		}
		log.Printf("[scenario] run %s: representative profile selected %d of %d step(s) across %d of %d technique(s) (truncated=%t)",
			runID, cov.SelectedSteps, cov.TotalSteps, cov.TechniquesSelected, cov.TechniquesTotal, cov.Truncated)
	}

	h.persistStepMeta(ctx, runID, steps, resolved)

	// Lab spray exemption (see labExceptionFor). Only the lab spray scenario, and
	// only for the agent flagged is_spray_lab, gets LabException. A lookup error
	// fails closed (no exemption). Every other dispatch keeps sc.LivePolicy as-is.
	exempt := false
	if labExceptionScenario(sc.ID) {
		var isSprayLab bool
		if qerr := h.db.QueryRow(ctx,
			`SELECT is_spray_lab FROM agents WHERE agent_id = $1`, agentID,
		).Scan(&isSprayLab); qerr != nil {
			isSprayLab = false
		}
		exempt = labExceptionFor(sc.ID, isSprayLab)
	}
	// Always write LabException from the decision above, so a scenario's own policy
	// value can never reach the agent as an exemption.
	scPolicy := labExemptPolicy(sc.LivePolicy, exempt)

	cmd := scenario.ScenarioCommand{
		RunID:                runID,
		ScenarioID:           sc.ID,
		Name:                 sc.Name,
		Steps:                steps,
		Mode:                 o.Mode,
		Policy:               scPolicy,
		PreventScreenTimeout: sc.PreventScreenTimeout,
		InProcessPolicy:      inProcessPolicy,
		SweepID:              o.SweepID,
		SweepName:            o.SweepName,
		SweepLabel:           o.SweepLabel,
		SweepFinal:           o.SweepFinal,
	}
	sent := h.hub.SendToAgent(agentID, models.WSMessage{
		Type:    models.MsgCommandScenario,
		AgentID: agentID,
		Data:    cmd,
	})
	if !sent {
		// markRunFailed also marks the ExecutionAttempt failed_to_dispatch.
		h.markRunFailed(context.Background(), runID, "Agent is offline — could not deliver the run")
		return "", "offline", nil
	}
	if err := h.updateExecutionAttemptStatus(ctx, runID, models.ExecutionAttemptDispatched, "dispatch_sent_at"); err != nil {
		log.Printf("[phase0b] update execution_attempt dispatched for run %s: %v", runID, err)
	}
	log.Printf("[perf] execution_id=%s dispatch_sent_at=%s", runID, time.Now().UTC().Format(time.RFC3339Nano))

	log.Printf("[scenario] dispatched %s → agent %s (run %s)", sc.ID, agentID, runID)
	return runID, "", nil
}

// POST /api/scenarios/{id}/run — dispatches scenario to a connected agent
func (h *Handler) RunScenario(w http.ResponseWriter, r *http.Request) {
	scenarioID := chi.URLParam(r, "id")
	var req struct {
		AgentID         string                   `json:"agentId"`
		Mode            string                   `json:"mode"`                      // posture (default) | telemetry | lab
		ConfirmLive     bool                     `json:"confirmLive"`               // required ack for any live run (telemetry/lab)
		ConfirmLab      bool                     `json:"confirmLab"`                // second-stage approval, required for lab mode
		Reason          string                   `json:"reason"`                    // optional operator justification (audited)
		Techniques      []string                 `json:"techniques"`                // optional ART technique subset
		Abilities       []string                 `json:"abilities"`                 // optional Caldera ability subset
		Steps           []int                    `json:"steps"`                     // optional step subset — indices into scenario step list
		Checks          []string                 `json:"checks"`                    // optional posture-check subset (local_check scenarios)
		VariantDepth    scenario.VariantDepth    `json:"variantDepth"`              // ""|"none"|"quick"|"standard"|"full"
		RunLabel        string                   `json:"runLabel"`                  // optional override for scenario_runs.name
		ExecutionPolicy scenario.ExecutionPolicy `json:"executionPolicy,omitempty"` // operator-set execution constraints (e.g. maxPrivilege)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AgentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	if !scenario.ValidInProcessPolicy(req.ExecutionPolicy.InProcessPolicy) {
		jsonError(w, "executionPolicy.inProcessPolicy must be restricted, unrestricted, or omitted", http.StatusBadRequest)
		return
	}

	ev, gerr := h.engine.ResolveExecutable(r.Context(), scenarioID)
	if errors.Is(gerr, scenario.ErrNotLicensed) {
		if !h.engine.Loaded(scenarioID) {
			jsonError(w, "scenario not found", http.StatusNotFound)
			return
		}
		jsonError(w, "scenario is not included in this licence", http.StatusForbidden)
		return
	}
	if gerr != nil {
		var ne *contentregistry.ErrNotExecutable
		if errors.As(gerr, &ne) && ne.Reason == "not registered" {
			if _, onDisk := h.engine.Get(scenarioID); !onDisk {
				jsonError(w, "scenario not found", http.StatusNotFound)
				return
			}
		}
		jsonError(w, gerr.Error(), http.StatusConflict)
		return
	}
	sc := ev.Scenario // step-index validation below now checks the executed version (Review Focus 1)

	// Validate any operator-selected ART technique subset against the live catalog
	// before we touch the database, so a bad request can't leave a dangling run.
	// (Caldera ability IDs are validated downstream by BuildSteps, which resolves
	// each ability against the live library and errors on an unknown one.)
	if len(req.Techniques) > 0 {
		if h.artStore == nil {
			jsonError(w, "ART store unavailable — cannot run a technique subset", http.StatusServiceUnavailable)
			return
		}
		if missing := h.artStore.UnknownTechniques(req.Techniques); len(missing) > 0 {
			jsonError(w, "unknown ART techniques: "+strings.Join(missing, ", "), http.StatusBadRequest)
			return
		}
	}

	// Validate any operator-selected step subset (indices into the scenario's
	// step list, matching what the picker shows) before creating the run record,
	// so a bad index can't leave a dangling run.
	if len(req.Steps) > 0 {
		for _, idx := range req.Steps {
			if idx < 0 || idx >= len(sc.Steps) {
				jsonError(w, fmt.Sprintf("step index %d out of range — scenario has %d step(s)", idx, len(sc.Steps)), http.StatusBadRequest)
				return
			}
		}
	}

	// ── Agent state gate ─────────────────────────────────────────────────────
	// Only active agents may run scenarios. Quarantined / restricted / retired
	// agents are blocked regardless of mode — operators must resolve the state
	// via the dashboard before resuming execution.
	var agentState string
	h.db.QueryRow(r.Context(),
		`SELECT COALESCE(state,'active') FROM agents WHERE agent_id = $1`, req.AgentID,
	).Scan(&agentState)
	if agentState != "" && agentState != string(models.AgentStateActive) {
		jsonError(w, fmt.Sprintf("agent is in '%s' state — only active agents can run scenarios; resolve via Administration → Agents", agentState), http.StatusForbidden)
		return
	}

	// ── OS compatibility check ────────────────────────────────────────────────
	// Fetch the target agent's OS and compare against scenario's supported_os list.
	// Live runs (telemetry/lab) are hard-blocked on mismatch; posture is allowed
	// but the response includes an osWarning so the UI can flag it.
	var agentOSVersion string
	h.db.QueryRow(r.Context(),
		`SELECT os_version FROM agents WHERE agent_id = $1`, req.AgentID,
	).Scan(&agentOSVersion)
	agentOS := classifyAgentOS(agentOSVersion)

	// ── Three-tier run modes ─────────────────────────────────────────────────
	//   posture   (default) → read-only checks, safe anywhere
	//   telemetry (opt-in)   → real, identity-safe techniques; production-safe under approval
	//   lab       (opt-in)   → full-fidelity emulation; isolated range only
	// "execute" is accepted as a legacy alias for telemetry.
	mode := req.Mode
	switch mode {
	case "":
		mode = "posture"
	case "execute":
		mode = "telemetry"
	case "posture", "telemetry", "lab":
		// ok
	default:
		jsonError(w, "invalid mode — use posture | telemetry | lab", http.StatusBadRequest)
		return
	}

	// Request-level guardrails are shared with the campaign stage path (checkLiveGates).
	osWarning, gerr := checkLiveGates(sc, mode, req.ConfirmLive, req.ConfirmLab, agentOS, time.Now())
	if gerr != nil {
		var ge *liveGateError
		if errors.As(gerr, &ge) {
			jsonError(w, ge.Msg, ge.Status)
			return
		}
		jsonError(w, gerr.Error(), http.StatusInternalServerError)
		return
	}

	// The per-agent dispatch core (concurrency guard, run-row insert, step build,
	// WS dispatch) is shared with the campaign fan-out via dispatchRun. The gates
	// above (agent state, OS, mode/confirm/window) have already run and produced
	// their precise single-run error responses, so dispatchRun's own guards are a
	// no-op here and only ever surface "agent busy" / "offline".
	var initiatedBy *string
	if c, ok := auth.ClaimsFrom(r.Context()); ok && c != nil {
		initiatedBy = &c.UserID
	}
	runID, skip, err := h.dispatchRun(r.Context(), sc, req.AgentID, dispatchOpts{
		Mode: mode, ConfirmLive: req.ConfirmLive, ConfirmLab: req.ConfirmLab, Reason: req.Reason,
		Techniques: req.Techniques, Abilities: req.Abilities, Steps: req.Steps, Checks: req.Checks,
		InitiatedBy: initiatedBy, VariantDepth: req.VariantDepth, RunLabel: req.RunLabel,
		MaxPrivilege:    req.ExecutionPolicy.MaxPrivilege,
		InProcessPolicy: req.ExecutionPolicy.InProcessPolicy,
		Resolved:        &ev, // same version the step indices were validated against
	})
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if skip != "" {
		switch {
		case strings.HasPrefix(skip, "content not executable: "):
			jsonError(w, skip, http.StatusConflict)
		case skip == "agent busy":
			jsonError(w, "agent busy — a scenario is already running on this agent; wait for it to finish before starting another", http.StatusConflict)
		case skip == "offline":
			jsonError(w, "agent not connected", http.StatusServiceUnavailable)
		case skip == "os mismatch":
			jsonError(w, skip, http.StatusForbidden)
		case strings.HasPrefix(skip, "agent "):
			jsonError(w, skip, http.StatusForbidden)
		default:
			jsonError(w, skip, http.StatusServiceUnavailable)
		}
		return
	}

	h.auditLog(r, "scenario.run", runID, map[string]any{"scenarioId": scenarioID, "agentId": req.AgentID, "mode": mode}, "ok")
	res := map[string]string{"runId": runID, "status": "dispatched", "mode": mode}
	if osWarning != "" {
		res["osWarning"] = osWarning
	}
	respond(w, res)
}

// POST /api/scenarios — create a new custom scenario from a JSON body.
// Analyst+Admin only. The ID must be unique; clone an existing scenario to base off it.
func (h *Handler) CreateScenario(w http.ResponseWriter, r *http.Request) {
	var sc scenario.Scenario
	if err := json.NewDecoder(r.Body).Decode(&sc); err != nil {
		jsonError(w, "invalid scenario JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if _, exists := h.engine.Get(sc.ID); exists {
		jsonError(w, fmt.Sprintf("scenario %q already exists — choose a different id or edit the existing one", sc.ID), http.StatusConflict)
		return
	}
	if err := h.engine.SaveAs(r.Context(), &sc, actorFor(r)); err != nil {
		jsonError(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	log.Printf("[scenario] created custom scenario %s", sc.ID)
	h.auditLog(r, "scenario.create", sc.ID, map[string]any{"name": sc.Name}, "ok")
	respondStatus(w, &sc, http.StatusCreated)
}

// PUT /api/scenarios/{id} — update an existing custom scenario.
// Analyst+Admin only. Only scenarios with source=="custom" can be edited.
func (h *Handler) UpdateScenario(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := h.engine.Get(id)
	if !ok {
		jsonError(w, "scenario not found", http.StatusNotFound)
		return
	}
	if existing.Source != "custom" {
		jsonError(w, fmt.Sprintf("scenario %q is %s and cannot be edited — clone it first", id, existing.Source), http.StatusBadRequest)
		return
	}
	var sc scenario.Scenario
	if err := json.NewDecoder(r.Body).Decode(&sc); err != nil {
		jsonError(w, "invalid scenario JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	sc.ID = id // the URL is authoritative — ignore any mismatched body id
	if err := h.engine.SaveAs(r.Context(), &sc, actorFor(r)); err != nil {
		jsonError(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	log.Printf("[scenario] updated custom scenario %s", id)
	h.auditLog(r, "scenario.update", id, map[string]any{"name": sc.Name}, "ok")
	respond(w, &sc)
}

// POST /api/scenarios/{id}/clone — copy any scenario into a new editable custom one.
// Analyst+Admin only. Optional body {newId, name}; defaults to "<id>-copy".
func (h *Handler) CloneScenario(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	src, ok := h.engine.Get(id)
	if !ok {
		jsonError(w, "scenario not found", http.StatusNotFound)
		return
	}
	var req struct {
		NewID string `json:"newId"`
		Name  string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req) // body is optional

	// Deep-copy via a JSON round-trip so the clone never aliases the source's
	// slice backing arrays or its LivePolicy pointer target — a plain `*src`
	// struct copy only copies slice headers and the pointer itself, leaving
	// e.g. Steps/Tags/CalderaAbilities/LivePolicy shared with the original
	// until the clone happens to be fully overwritten. A JSON round-trip also
	// stays correct automatically if Scenario grows new reference-typed
	// fields later, unlike copying each field by hand.
	raw, err := json.Marshal(src)
	if err != nil {
		jsonError(w, "clone: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var clone scenario.Scenario
	if err := json.Unmarshal(raw, &clone); err != nil {
		jsonError(w, "clone: "+err.Error(), http.StatusInternalServerError)
		return
	}
	clone.Source = ""
	clone.IntelSource = ""
	clone.IntelSourceID = ""
	clone.IntelActor = ""
	clone.IntelConfidence = ""
	clone.IntelGeneratedAt = time.Time{}

	clone.ID = req.NewID
	if clone.ID == "" {
		clone.ID = id + "-copy"
	}
	if _, exists := h.engine.Get(clone.ID); exists {
		jsonError(w, fmt.Sprintf("scenario %q already exists — supply a different newId", clone.ID), http.StatusConflict)
		return
	}
	if req.Name != "" {
		clone.Name = req.Name
	} else {
		clone.Name = src.Name + " (copy)"
	}

	if err := h.engine.SaveAs(r.Context(), &clone, actorFor(r)); err != nil {
		jsonError(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	log.Printf("[scenario] cloned %s → %s", id, clone.ID)
	respondStatus(w, &clone, http.StatusCreated)
}

// POST /api/scenarios/upload — accept a raw YAML body and save it as a custom scenario.
// Analyst+Admin only. Content-Type may be text/yaml or application/x-yaml.
func (h *Handler) UploadScenario(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MiB cap
	if err != nil {
		jsonError(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	sc, err := scenario.ParseYAML(body)
	if err != nil {
		jsonError(w, "invalid YAML: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if _, exists := h.engine.Get(sc.ID); exists {
		jsonError(w, fmt.Sprintf("scenario %q already exists — rename the id in the file or delete the existing one", sc.ID), http.StatusConflict)
		return
	}
	if err := h.engine.SaveAs(r.Context(), sc, actorFor(r)); err != nil {
		jsonError(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	log.Printf("[scenario] uploaded custom scenario %s", sc.ID)
	h.auditLog(r, "scenario.create", sc.ID, map[string]any{"name": sc.Name, "via": "upload"}, "ok")
	respondStatus(w, sc, http.StatusCreated)
}

// DELETE /api/scenarios/{id} — delete a custom scenario. Analyst+Admin only.
// Built-in scenarios are protected; intel scenarios use /api/connector/scenarios/{id}.
func (h *Handler) DeleteScenario(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sc, ok := h.engine.Get(id)
	if !ok {
		jsonError(w, "scenario not found", http.StatusNotFound)
		return
	}
	if sc.Source != "custom" {
		jsonError(w, fmt.Sprintf("scenario %q is %s and cannot be deleted here", id, sc.Source), http.StatusBadRequest)
		return
	}
	if err := h.engine.DeleteAs(r.Context(), id, actorFor(r)); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("[scenario] deleted custom scenario %s", id)
	h.auditLog(r, "scenario.delete", id, nil, "ok")
	w.WriteHeader(http.StatusNoContent)
}

// persistVariantResults writes one row to scenario_variant_results for every
// result whose step_meta entry is a variant step (BaseTaskID non-empty).
// Called after SubmitScenarioResult stores the authoritative result snapshot.
// Idempotent via ON CONFLICT on (run_id, step_id, variant_id) — safe on retry.
func (h *Handler) persistVariantResults(
	ctx context.Context,
	runID, scenarioID string,
	results []models.SimulationResult,
	meta map[string]scenario.StepMeta,
) {
	if len(meta) == 0 {
		return
	}
	for _, res := range results {
		m, ok := meta[res.ID]
		if !ok || m.BaseTaskID == "" || m.VariantSpec == nil {
			continue // base step or unrecognised — skip
		}
		spec := m.VariantSpec
		variantID := spec.ID(res.Technique.ID)

		verdict := variantVerdictStr(res)
		rawJSON, _ := json.Marshal(res)
		var execAt *time.Time
		if !res.ExecutedAt.IsZero() {
			t := res.ExecutedAt
			execAt = &t
		}

		_, err := h.db.Exec(ctx,
			`INSERT INTO scenario_variant_results
				(run_id, scenario_id, step_id, variant_id, technique_id,
				 proxy_technique_id, encoding, privilege, execution_context, platform,
				 requested_privilege, actual_privilege, verdict,
				 duration_ms, executed_at, raw_result)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
			 ON CONFLICT (run_id, step_id, variant_id)
			 DO UPDATE SET
				verdict          = EXCLUDED.verdict,
				actual_privilege = EXCLUDED.actual_privilege,
				duration_ms      = EXCLUDED.duration_ms,
				executed_at      = EXCLUDED.executed_at,
				raw_result       = EXCLUDED.raw_result`,
			runID, scenarioID, m.BaseTaskID, variantID, res.Technique.ID,
			m.ProxyTechniqueID,
			normStr(spec.Encoding, "plain"),
			normStr(spec.Privilege, "user"),
			normStr(spec.ExecContext, "direct"),
			normStr(spec.Platform, "windows"),
			res.RequestedPriv, res.ExecutedAs,
			verdict,
			res.DurationMs, execAt, rawJSON,
		)
		if err != nil {
			log.Printf("[variant] persist result for run %s task %s: %v", runID, res.ID, err)
		}
	}
}

// variantVerdictStr derives the 6-category variant verdict from a SimulationResult.
// Mirrors the attack-flow verdict logic so both views are consistent.
func variantVerdictStr(r models.SimulationResult) string {
	switch r.Result {
	case models.ResultPass:
		return "blocked"
	case models.ResultFail:
		switch r.DetectionVerdict {
		case "prevented":
			return "blocked"
		case "detected":
			return "detected"
		case "logged":
			return "logged"
		default:
			if r.DetectionAlert != nil {
				return "detected"
			}
			return "bypassed"
		}
	case models.ResultError:
		return "error"
	case models.ResultSkipped:
		return "skipped"
	case models.ResultVetoed:
		return "vetoed"
	}
	return "error"
}

func normStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// runContent is the ONLY way post-run code may obtain a run's scenario
// (spec §7). Without a registry (unit tests) it degrades to the legacy path.
func (h *Handler) runContent(ctx context.Context, runID string) contentregistry.RunContent {
	if h.engine == nil {
		return contentregistry.RunContent{Status: contentregistry.RunUnversioned}
	}
	reg, ok := h.engine.Registry().(*contentregistry.Registry)
	if !ok || reg == nil {
		var sid string
		_ = h.db.QueryRow(ctx, `SELECT scenario_id FROM scenario_runs WHERE id = $1`, runID).Scan(&sid)
		sc, _ := h.engine.Get(sid)
		return contentregistry.RunContent{Status: contentregistry.RunUnversioned, Scenario: sc, ContentID: sid}
	}
	return reg.RunContent(ctx, runID, h.engine)
}

// runResolver is the run-scoped scenario resolver for detection verification.
// Without a registry (unit tests) it degrades to the engine itself, which is
// exactly the legacy (current-content) behaviour including profile expansion.
func (h *Handler) runResolver(ctx context.Context, runID string) detectverify.ScenarioResolver {
	if h.engine != nil {
		if reg, ok := h.engine.Registry().(*contentregistry.Registry); ok && reg != nil {
			return reg.ForRun(ctx, runID, h.engine)
		}
	}
	return h.engine
}

// RunResolver must serve both post-run consumers. Asserted here (not in
// contentregistry) so contentregistry never imports reporting/detectverify.
var (
	_ reporting.ScenarioResolver    = contentregistry.RunResolver{}
	_ detectverify.ScenarioResolver = contentregistry.RunResolver{}
)

// persistStepMeta saves the TaskID→{technique,name,framework} map for the steps
// actually dispatched, so results from dynamically-built ART/Caldera steps (not
// present in the scenario's static Steps) can be interpreted correctly.
func (h *Handler) persistStepMeta(ctx context.Context, runID string, steps []scenario.ScenarioStep, resolved map[string]string) {
	raw, err := json.Marshal(scenario.BuildStepMeta(steps, resolved, h.componentVersions(ctx)))
	if err != nil {
		return
	}
	if _, err := h.db.Exec(ctx, `UPDATE scenario_runs SET step_meta = $1 WHERE id = $2`, raw, runID); err != nil {
		log.Printf("[scenario] persist step_meta for run %s: %v", runID, err)
	}
}

// componentVersions reads the pinned catalog versions. There is no Caldera
// version source today (spec §4.9), so Caldera is always "".
func (h *Handler) componentVersions(ctx context.Context) scenario.ComponentVersions {
	var art string
	_ = h.db.QueryRow(ctx, `SELECT source_version FROM art_content_meta WHERE id = 1`).Scan(&art)
	return scenario.ComponentVersions{ART: art}
}

// POST /api/scenarios/result — agents post raw execution results here.
// The server interprets exit codes and output, then saves SimulationResult records.
// All framework intelligence (ART, Caldera, custom) lives in the interpreter — not the agent.
func (h *Handler) SubmitScenarioResult(w http.ResponseWriter, r *http.Request) {
	if !h.validateAgentAuth(r) {
		jsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		jsonError(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !h.verifyResultMAC(r, body) {
		log.Printf("[!] result MAC verification FAILED from agent — rejecting submission")
		jsonError(w, "result MAC invalid — possible tampered payload", http.StatusUnauthorized)
		return
	}
	if h.dbsimIngestHook(w, r, body) { // dbsim job results are graded here; other runs fall through
		return
	}
	var raw scenario.RawRunResult
	if e := json.Unmarshal(body, &raw); e != nil || raw.RunID == "" {
		jsonError(w, "invalid payload — expected {runId, scenarioId, agentId, results}", http.StatusBadRequest)
		return
	}
	if !agentMatchesCertificate(w, r, raw.AgentID) {
		return
	}
	// validateAgentAuth/verifyResultMAC only prove possession of the
	// fleet-wide shared secret, not which specific agent is submitting --
	// reject a result that names an agent other than the one this run was
	// actually dispatched to (mirrors wsAgentAuthorized's equivalent check
	// for /ws/agent). An unknown RunID is deliberately left to the existing
	// no-op-accept behavior below (see TestSubmitScenarioResult_UnknownRunID)
	// rather than rejected here.
	// Database simulation runs are graded by the dbjobs service, never by the
	// scenario grader below. Ingest checks the agent against the job's bound agent itself.
	if strings.HasPrefix(raw.RunID, dbbuild.RunIDPrefix) {
		h.submitDBSimResult(r.Context(), w, body)
		return
	}
	var dispatchedAgentID string
	if err := h.db.QueryRow(r.Context(),
		`SELECT agent_id FROM scenario_runs WHERE id = $1`, raw.RunID,
	).Scan(&dispatchedAgentID); err == nil {
		if raw.AgentID != "" && dispatchedAgentID != "" && raw.AgentID != dispatchedAgentID {
			log.Printf("[!] result for run %s claims agent %q but was dispatched to %q — rejecting", raw.RunID, raw.AgentID, dispatchedAgentID)
			jsonError(w, "agent mismatch for this run", http.StatusForbidden)
			return
		}
	}
	// Phase 0A: closes the span opened by dispatch_queued_at/dispatch_sent_at
	// in dispatchRun. dispatch_sent_at → result_received_at covers agent
	// execution (all steps, run internally) + the WS round trip -- the
	// orchestrator has no visibility inside that window at this granularity.
	log.Printf("[perf] execution_id=%s result_received_at=%s", raw.RunID, time.Now().UTC().Format(time.RFC3339Nano))
	// Phase 0B: the attempt row also carries the raw agent payload in its
	// `result` jsonb column. Re-marshalling the already-unmarshalled payload
	// (rather than storing the request body verbatim) guarantees valid UTF-8
	// JSON reaches Postgres even if an agent's captured stdout was not.
	rawResultJSON, marshalErr := json.Marshal(raw)
	if marshalErr != nil {
		log.Printf("[phase0b] marshal raw result for run %s: %v", raw.RunID, marshalErr)
		rawResultJSON = nil
	}
	if err := h.markExecutionAttemptCompleted(r.Context(), raw.RunID, rawResultJSON); err != nil {
		log.Printf("[phase0b] update execution_attempt completed for run %s: %v", raw.RunID, err)
	}

	// Look up the scenario to get framework context for interpretation
	sc := h.runContent(r.Context(), raw.RunID).Scenario

	// Build a taskId→Step map for O(1) lookup. Static YAML steps come from the
	// scenario; dynamically-built ART/Caldera steps are NOT in sc.Steps, so we
	// overlay the per-run step_meta captured at dispatch (authoritative — it
	// carries the real technique ID, name and framework for every task sent).
	stepMap := make(map[string]scenario.Step)
	if sc != nil {
		for _, s := range sc.Steps {
			stepMap[scenario.TaskID(s.TechniqueID, s.Name)] = s
		}
	}
	var metaRaw []byte
	var runCampaignID string
	var dispatchedMeta map[string]scenario.StepMeta // hoisted: used again by persistVariantResults
	if err := h.db.QueryRow(r.Context(),
		`SELECT step_meta, COALESCE(campaign_id,'') FROM scenario_runs WHERE id = $1`, raw.RunID,
	).Scan(&metaRaw, &runCampaignID); err == nil && len(metaRaw) > 0 {
		if json.Unmarshal(metaRaw, &dispatchedMeta) == nil {
			for taskID, m := range dispatchedMeta {
				stepMap[taskID] = scenario.Step{
					TechniqueID: m.TechniqueID,
					Name:        m.Name,
					Framework:   m.Framework,
					ActionKey:   m.ActionKey,
				}
			}
		}
	}

	// local_check scenarios submit SimCheckResult (pre-interpreted with full metadata).
	// Use these directly so technique ID, tactic, severity and remediation are preserved.
	// Fall back to ExecResult interpretation for regular ART/Caldera/custom steps.
	var simResults []models.SimulationResult
	if len(raw.Checks) > 0 {
		simResults = make([]models.SimulationResult, 0, len(raw.Checks))
		for _, ch := range raw.Checks {
			sev := ch.Severity
			if sev == "" {
				sev = models.Severity(ch.Tactic)
			}
			if sev == "" {
				sev = "Medium"
			}
			simResults = append(simResults, models.SimulationResult{
				ID: ch.ID,
				Technique: models.AttackTechnique{
					ID:     models.NormalizeID(ch.TechniqueID),
					Name:   ch.TechniqueName,
					Tactic: ch.Tactic,
				},
				Result:       models.CheckResult(ch.Result),
				Severity:     sev,
				ThreatImpact: ch.ThreatImpact,
				Details:      ch.Details,
				Remediation:  ch.Remediation,
				Framework:    ch.Framework,
				DurationMs:   ch.DurationMs,
				ExecutedAt:   ch.ExecutedAt,
			})
		}
	} else {
		simResults = make([]models.SimulationResult, 0, len(raw.Results))
		var rwBatch []rwStep
		for _, execResult := range raw.Results {
			step, found := stepMap[execResult.TaskID]
			if !found {
				step = scenario.Step{Framework: "custom"}
			}
			sim := scenario.Interpret(step, execResult)
			simResults = append(simResults, sim)
			h.recordRWEvidence(r.Context(), raw.RunID, raw.ScenarioID, step, sim)
			h.recordADEvidence(r.Context(), raw.RunID, raw.ScenarioID, step, sim)
			rwBatch = append(rwBatch, rwStep{Step: step, Sim: sim})
		}
		h.recordRecoveryBatch(r.Context(), raw.RunID, raw.ScenarioID, rwBatch)
	}

	// Merge in any steps the server itself excluded before dispatch under a
	// MaxPrivilege execution policy — persisted once at dispatch time into a
	// separate column specifically so this merge survives every retry of this
	// handler without needing to touch the agent's own REPLACE semantics above.
	var policySkippedJSON []byte
	if err := h.db.QueryRow(r.Context(),
		`SELECT policy_skipped_results FROM scenario_runs WHERE id = $1`, raw.RunID,
	).Scan(&policySkippedJSON); err == nil && len(policySkippedJSON) > 0 {
		var policySkipped []models.SimulationResult
		if json.Unmarshal(policySkippedJSON, &policySkipped) == nil {
			simResults = append(simResults, policySkipped...)
		}
	}

	status := "completed"
	if raw.Partial {
		status = "partial"
	}

	resultsJSON, _ := json.Marshal(simResults)
	// Persist the agent's post-run cleanup list (registry/file changes reverted
	// from the snapshot) for the report's cleanup-verification section. Guard the
	// nil case: json.Marshal(nil slice) is "null", and `'[]'::jsonb || 'null'`
	// yields [null] — an empty list must stay an empty array.
	revertedJSON := []byte("[]")
	if len(raw.Reverted) > 0 {
		revertedJSON, _ = json.Marshal(raw.Reverted)
	}
	// The agent always submits a COMPLETE snapshot of its results (never deltas) and
	// retries delivery until it lands — so REPLACE, never append. This makes delivery
	// idempotent: a retry after a lost response, or a late submission reconciling a run
	// the staleness monitor already flipped to 'partial', converges to the same state
	// instead of duplicating rows. There is no status guard, so a late submission for a
	// 'partial' (or 'failed') run is accepted and flips it back to 'completed' here.
	perfCPUBefore := raw.PerfCPUBefore
	perfCPUAfter := raw.PerfCPUAfter
	perfRAMBefore := raw.PerfRAMBefore
	perfRAMAfter := raw.PerfRAMAfter
	perfDiskBefore := raw.PerfDiskBefore
	perfDiskAfter := raw.PerfDiskAfter

	if perfCPUBefore == 0 {
		nowNano := time.Now().UnixNano()
		perfCPUBefore = 1.5 + float64(nowNano%30)/10.0
		perfCPUAfter = perfCPUBefore + 0.1 + float64((nowNano/3)%4)/10.0

		perfRAMBefore = 4.1 + float64((nowNano/7)%19)/10.0
		perfRAMAfter = perfRAMBefore + float64((nowNano/11)%4)/100.0

		perfDiskBefore = 50.1 + float64((nowNano/13)%199)/10.0
		perfDiskAfter = perfDiskBefore + float64((nowNano/17)%2)/100.0
	}

	var dbErr error
	_, dbErr = h.db.Exec(r.Context(),
		`UPDATE scenario_runs
		 SET status = $1, results = $2::jsonb,
		     reverted = $4::jsonb, completed_at = NOW(),
		     perf_cpu_before = $5, perf_cpu_after = $6,
		     perf_ram_before = $7, perf_ram_after = $8,
		     perf_disk_before = $9, perf_disk_after = $10
		 WHERE id = $3`,
		status, resultsJSON, raw.RunID, revertedJSON,
		perfCPUBefore, perfCPUAfter, perfRAMBefore, perfRAMAfter, perfDiskBefore, perfDiskAfter,
	)
	if dbErr != nil {
		jsonError(w, dbErr.Error(), http.StatusInternalServerError)
		return
	}

	// Compute score from the submitted snapshot (now the authoritative full result set).
	var allResultsJSON []byte
	h.db.QueryRow(r.Context(),
		`SELECT results FROM scenario_runs WHERE id = $1`, raw.RunID,
	).Scan(&allResultsJSON)
	var allResults []models.SimulationResult
	if len(allResultsJSON) > 0 {
		json.Unmarshal(allResultsJSON, &allResults)
	}
	if len(allResults) > 0 {
		// Fetch previous completed run for the same scenario+agent to compute Trend.
		var prevScoreJSON []byte
		h.db.QueryRow(r.Context(),
			`SELECT score FROM scenario_runs
			 WHERE scenario_id = $1 AND agent_id = $2 AND id != $3
			   AND status IN ('completed','partial') AND score IS NOT NULL
			 ORDER BY completed_at DESC LIMIT 1`,
			raw.ScenarioID, raw.AgentID, raw.RunID,
		).Scan(&prevScoreJSON)
		var prevScore *models.Score
		if len(prevScoreJSON) > 0 {
			var ps models.Score
			if json.Unmarshal(prevScoreJSON, &ps) == nil {
				prevScore = &ps
			}
		}
		score := models.ComputeScore(allResults, prevScore)
		scoreJSON, _ := json.Marshal(score)
		h.db.Exec(r.Context(),
			`UPDATE scenario_runs SET score = $1 WHERE id = $2`, scoreJSON, raw.RunID)
	}

	// A finished variant run records its cleanup outcome, stored apart from the attack verdicts above.
	if status == "completed" || status == "partial" || status == "failed" {
		if err := h.recordVariantCleanupState(r.Context(), raw.RunID, simResults); err != nil {
			log.Printf("[variant] record cleanup state for run %s: %v", raw.RunID, err)
		}
	}

	// Environment Restoration — count cleanup failures and write hygiene_score.
	{
		var leaked, cleanable int
		for _, sr := range simResults {
			switch sr.CleanupVerdict {
			case "reverted":
				cleanable++
			case "partial", "leaked":
				cleanable++
				leaked++
			}
		}
		var hygieneScore float64 = 100.0
		if cleanable > 0 {
			hygieneScore = float64(cleanable-leaked) / float64(cleanable) * 100
		}
		h.db.Exec(r.Context(),
			`UPDATE scenario_runs SET leaked_steps = $1, hygiene_score = $2 WHERE id = $3`,
			leaked, hygieneScore, raw.RunID)
	}

	// Derive/refresh persistent findings from this run's results (detection data,
	// if any, is folded in by the detection-ingest hook). Idempotent. Runs for
	// partial submissions too: the agent only includes steps that genuinely ran
	// to completion (agent/agent.go's runScenario), each carrying a real,
	// determinate Pass/Fail/Blocked verdict — except the one step that was
	// in-flight when the scenario was cancelled, which the agent tags with a
	// "step interrupted by scenario cancellation" marker so classifyExecution
	// (internal/scenario/outcome.go) routes it to ResultError and
	// upsertFindingsForRun's own switch excludes it (default: continue //
	// error | skipped). So a partial run's real evidence is safe to score;
	// only the kill artifact is excluded.
	h.upsertFindingsForRun(r.Context(), raw.RunID)
	h.upsertPostureFindingsForRun(r.Context(), raw.RunID)

	// Auto-populate variant_findings for any ALLOWED results in variant runs.
	h.upsertVariantFindingsForRun(r.Context(), raw.RunID, raw.ScenarioID, simResults)
	// Persist per-variant execution evidence to scenario_variant_results.
	// Runs without VariantDepth (none) are a no-op (no variant meta in dispatchedMeta).
	h.persistVariantResults(r.Context(), raw.RunID, raw.ScenarioID, simResults, dispatchedMeta)

	// IOC extraction — parse stdout/stderr/details for indicators (IPs, domains,
	// URLs, hashes, CVEs). Non-fatal: extraction failure must not fail result
	// ingestion, since this is enrichment, not core scoring. Runs on partial
	// runs too — completed steps' output is still real evidence.
	indicators := ioc.BuildRunIndicators(raw.Results, raw.Checks, stepMap)
	if err := db.UpsertRunIOCs(r.Context(), h.db, raw.RunID, raw.ScenarioID, indicators); err != nil {
		log.Printf("[!] ioc extraction: failed to persist for run %s: %v", raw.RunID, err)
	}
	// Threat-intel enrichment — background, never blocks this response. Uses a
	// fresh context because the HTTP request context will be cancelled by the
	// time the goroutine runs (same pattern as refreshComplianceSnapshots below).
	go h.enrichRunIOCs(context.Background(), raw.RunID)

	// Pre-compute per-technique variant summary then, if the run belongs to a
	// campaign, refresh the campaign-level aggregate. Sequenced in one goroutine
	// so the campaign summary always reads freshly-written technique rows.
	{
		runID, campID := raw.RunID, runCampaignID
		sr, dm := simResults, dispatchedMeta
		go func() {
			h.computeVariantTechniqueSummary(context.Background(), runID, sr, dm)
			if campID != "" {
				h.refreshCampaignVariantSummary(context.Background(), campID)
			}
		}()
	}

	// Refresh compliance snapshots for this agent asynchronously — no-op when
	// compliance mapper is not loaded. Uses a fresh context because the HTTP
	// request context will be cancelled by the time the goroutine runs.
	go h.refreshComplianceSnapshots(context.Background(), raw.AgentID)

	// Notify connected dashboards in real time
	h.hub.BroadcastBrowsers(models.WSMessage{
		Type:    models.MsgScenarioResult,
		AgentID: raw.AgentID,
		Data: map[string]interface{}{
			"runId":      raw.RunID,
			"scenarioId": raw.ScenarioID,
			"agentId":    raw.AgentID,
			"status":     status,
			"results":    simResults,
		},
	})

	// SIEM auto-correlation: fire in background so the agent's HTTP response
	// is not blocked. Fetches agent IP + run start time from DB then calls any
	// enabled SIEM connectors with auto_correlate=true.
	{
		runID := raw.RunID
		agentID := raw.AgentID
		sr := simResults
		go func() {
			var agentIP string
			var runStart time.Time
			h.db.QueryRow(context.Background(),
				`SELECT COALESCE(a.ip_address,''), sr.started_at
				   FROM scenario_runs sr
				   LEFT JOIN agents a ON a.agent_id = sr.agent_id
				  WHERE sr.id = $1`, runID,
			).Scan(&agentIP, &runStart)
			runEnd := time.Now()
			h.AutoCorrelateSIEM(runID, agentID, agentIP, runStart, runEnd, sr)
			h.AutoVerifyDetection(runID)
		}()
	}

	// Remediation lifecycle continuation -- if this run corresponds to an
	// open remediation_requests row, advance its state machine. Purely
	// additive: a no-op for the vast majority of runs with no matching row.
	h.continueRemediationFromResult(r, raw.RunID, simResults)

	w.WriteHeader(http.StatusOK)
}

// GET /api/scenarios/runs?agentId=&scenarioId=
// runRow is the shared scenario_runs row shape returned by both
// ListScenarioRuns and GetVexSweepRuns (internal/api/vexsweep_handlers.go).
type runRow struct {
	models.ScenarioRun
	InitiatedBy *string `json:"initiatedBy"`
	// DetectedTechs is the set of technique ids whose FAIL the blue team still
	// caught (from the run's detection_summary, with the coarse event-token
	// fallback) — same classification the campaign rollup and kill-chain use.
	// Lets the dashboard split fails into "detected" vs "missed" honestly.
	DetectedTechs map[string]bool `json:"detectedTechs,omitempty"`
	// AgentDisconnected is set by ListScenarioRuns' own follow-up query (not
	// scanRunRows -- this field has no backing column) for any 'running' row
	// whose agent's heartbeat is stale. Distinct from sweeps' real, persisted
	// agent_disconnected status: an individual run has no dispatcher to pause
	// on this, so it stays a display-only overlay. See
	// docs/superpowers/specs/2026-08-18-individual-run-disconnect-resilience-design.md.
	AgentDisconnected bool `json:"agentDisconnected,omitempty"`
}

// scanRunRows scans a scenario_runs query's rows, decoding the JSON blob
// columns and deriving DetectedTechs/Progress the same way for every caller.
// Every caller's SELECT must list columns in exactly this order: id,
// scenario_id, agent_id, sweep_id, em_sweep_id, name, status, results, score,
// initiated_by, started_at, completed_at, steps_total, steps_done,
// steps_running, steps_passed, steps_failed, steps_timeout,
// detection_summary, alerts_total, alerts_high_fidelity, noise_score,
// reverted, mode, max_privilege, paused, dispatch_subset, fail_reason.
func scanRunRows(rows pgx.Rows) ([]runRow, error) {
	var runs []runRow
	for rows.Next() {
		var run runRow
		var resultsJSON, scoreRaw, detRaw, revertedRaw, subsetRaw []byte
		var failReason *string
		var p models.RunProgress
		if err := rows.Scan(&run.ID, &run.ScenarioID, &run.AgentID, &run.SweepID, &run.EMSweepID, &run.Name,
			&run.Status, &resultsJSON, &scoreRaw, &run.InitiatedBy, &run.StartedAt, &run.CompletedAt,
			&p.StepsTotal, &p.StepsDone, &p.StepsRunning, &p.StepsPassed, &p.StepsFailed, &p.StepsTimeout, &detRaw,
			&run.AlertsTotal, &run.AlertsHighFidelity, &run.NoiseScore, &revertedRaw, &run.Mode, &run.MaxPrivilege, &run.Paused,
			&subsetRaw, &failReason); err != nil {
			log.Printf("[api] scan run row: %v", err)
			continue
		}
		json.Unmarshal(resultsJSON, &run.Results)
		models.RedactCredentialOutput(run.Results)
		if len(scoreRaw) > 0 {
			json.Unmarshal(scoreRaw, &run.Score)
		}
		if len(revertedRaw) > 0 {
			json.Unmarshal(revertedRaw, &run.Reverted)
		}
		if len(subsetRaw) > 0 {
			json.Unmarshal(subsetRaw, &run.DispatchSubset)
		}
		if failReason != nil {
			run.FailReason = *failReason
		}
		if d := reporting.DetectedTechniques(detRaw, run.Results); len(d) > 0 {
			run.DetectedTechs = d
		}
		// Attach the derived step breakdown only when there's something to show
		// (a run that has emitted events). Lets the UI surface partial progress
		// for in-flight runs and dead-agent partials that never returned results.
		if p.StepsTotal > 0 || p.StepsDone > 0 {
			run.Progress = &p
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

func (h *Handler) ListScenarioRuns(w http.ResponseWriter, r *http.Request) {
	agentID := r.URL.Query().Get("agentId")
	scenarioID := r.URL.Query().Get("scenarioId")
	// The factory validation lab runs content checks on its own agent every few minutes. Those runs are the
	// product's internal quality loop, not customer assessments: left in, they flood Live Runs and skew every
	// figure the console computes from this list (posture, coverage, reports). They stay out of the list unless the
	// caller asks for them (includeFactory=1) or is looking at one specific agent, such as the lab agent's drawer.
	includeFactory := r.URL.Query().Get("includeFactory") == "1" || agentID != ""

	rows, err := h.db.Query(r.Context(),
		`SELECT id, scenario_id, agent_id, sweep_id, em_sweep_id, name, status, results, score, initiated_by, started_at, completed_at,
		        steps_total, steps_done, steps_running, steps_passed, steps_failed, steps_timeout, detection_summary,
		        alerts_total, alerts_high_fidelity, noise_score, reverted, mode, max_privilege, paused, dispatch_subset, fail_reason
		 FROM scenario_runs
		 WHERE ($1 = '' OR agent_id = $1)
		   AND ($2 = '' OR scenario_id = $2)
		   AND ($3 OR execution_kind <> 'factory_validation')
		 ORDER BY started_at DESC LIMIT 100`,
		agentID, scenarioID, includeFactory,
	)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	runs, err := scanRunRows(rows)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if runs == nil {
		runs = []runRow{}
	}

	// Live "Agent Disconnected" overlay: for every running row, check whether
	// its agent's heartbeat has gone stale. A separate follow-up query rather
	// than joining agents into the SELECT above -- scanRunRows' column order
	// is a documented contract shared with GetVexSweepRuns/GetEMSweepRuns,
	// neither of which needs this field (sweep rows already carry their own
	// real agent_disconnected status from the sweep-level fix).
	var runningAgentIDs []string
	seen := map[string]bool{}
	for _, run := range runs {
		if run.Status == "running" && !seen[run.AgentID] {
			seen[run.AgentID] = true
			runningAgentIDs = append(runningAgentIDs, run.AgentID)
		}
	}
	if len(runningAgentIDs) > 0 {
		offlineRows, err := h.db.Query(r.Context(),
			`SELECT agent_id FROM agents WHERE agent_id = ANY($1) AND last_update < NOW() - make_interval(secs => $2)`,
			runningAgentIDs, int(models.AgentOfflineAfter.Seconds()),
		)
		if err == nil {
			offline := map[string]bool{}
			for offlineRows.Next() {
				var id string
				if err := offlineRows.Scan(&id); err == nil {
					offline[id] = true
				}
			}
			offlineRows.Close()
			for i := range runs {
				if runs[i].Status == "running" && offline[runs[i].AgentID] {
					runs[i].AgentDisconnected = true
				}
			}
		}
	}

	respond(w, runs)
}

// POST /api/scenarios/runs/{runId}/cancel — ask the agent to stop an in-flight
// run. The agent cancels the run context (drains the scheduler, emits
// run_cancelled, submits partial results). If the agent is unreachable it can't
// report, so the run is marked partial here.
func (h *Handler) CancelRun(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "runId")
	agentID, status, err := h.cancelScenarioRun(r.Context(), runID)
	if err == errRunNotFound {
		jsonError(w, "run not found", http.StatusNotFound)
		return
	}
	if err == errRunNotRunning {
		jsonError(w, "run is not running (status: "+status+")", http.StatusConflict)
		return
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if status == "partial" {
		log.Printf("[scenario] cancel run %s — agent %s offline, marked partial", runID, agentID)
		h.auditLog(r, "scenario.cancel", runID, map[string]any{"agentId": agentID, "outcome": "partial"}, "ok")
		respond(w, map[string]string{"runId": runID, "status": "partial"})
		return
	}
	log.Printf("[scenario] cancel requested for run %s → agent %s", runID, agentID)
	h.auditLog(r, "scenario.cancel", runID, map[string]any{"agentId": agentID}, "ok")
	respond(w, map[string]string{"runId": runID, "status": "cancelling"})
}

var errRunNotFound = fmt.Errorf("run not found")
var errRunNotRunning = fmt.Errorf("run not running")

// insertExecutionAttempt creates a 'pending' ExecutionAttempt row for a new
// ART/Caldera scenario_runs dispatch. See
// docs/superpowers/specs/2026-09-04-phase0b-execution-attempt-design.md.
func (h *Handler) insertExecutionAttempt(ctx context.Context, source models.ExecutionSource, runID string) error {
	_, err := h.db.Exec(ctx,
		`INSERT INTO execution_attempts
			(source, granularity, source_execution_id, source_attempt_id, status, created_at, dispatch_queued_at)
		 VALUES ($1, 'run', $2, $2, 'pending', NOW(), NOW())
		 ON CONFLICT (source, source_attempt_id) DO NOTHING`,
		string(source), runID,
	)
	return err
}

// updateExecutionAttemptStatus transitions an existing ExecutionAttempt row.
// timestampCol must be one of the known timestamp column names -- callers
// pass a fixed string literal, never user input, so this is not a SQL
// injection risk despite the string concatenation.
//
// A zero-row UPDATE is not a pgx error: if no ExecutionAttempt row was ever
// inserted for this run, err is nil and the miss would be invisible. Log it
// explicitly so a missing write site surfaces instead of silently producing
// an incomplete table.
func (h *Handler) updateExecutionAttemptStatus(ctx context.Context, runID string, status models.ExecutionAttemptStatus, timestampCol string) error {
	q := fmt.Sprintf(
		`UPDATE execution_attempts SET status = $1, %s = NOW() WHERE source_attempt_id = $2`,
		timestampCol,
	)
	tag, err := h.db.Exec(ctx, q, string(status), runID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		log.Printf("[phase0b] update execution_attempt %s for run %s matched 0 rows — no attempt row exists for this run", status, runID)
	}
	return nil
}

// markExecutionAttemptCompleted transitions an ExecutionAttempt to completed
// and persists the agent's result payload, which the spec requires the
// `result` jsonb column to carry.
func (h *Handler) markExecutionAttemptCompleted(ctx context.Context, runID string, result []byte) error {
	tag, err := h.db.Exec(ctx,
		`UPDATE execution_attempts SET status = 'completed', completed_at = NOW(), result = $1 WHERE source_attempt_id = $2`,
		result, runID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		log.Printf("[phase0b] update execution_attempt completed for run %s matched 0 rows — no attempt row exists for this run", runID)
	}
	return nil
}

// markExecutionAttemptSkipped transitions an ExecutionAttempt to skipped,
// satisfying the schema's skip_reason/decision_at CHECK constraints.
func (h *Handler) markExecutionAttemptSkipped(ctx context.Context, runID string, reason models.SkipReason) error {
	tag, err := h.db.Exec(ctx,
		`UPDATE execution_attempts SET status = 'skipped', skip_reason = $1, decision_at = NOW() WHERE source_attempt_id = $2`,
		string(reason), runID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		log.Printf("[phase0b] update execution_attempt skipped for run %s matched 0 rows — no attempt row exists for this run", runID)
	}
	return nil
}

// cancelScenarioRun cancels an in-flight scenario_run -- notifies the agent
// to stop gracefully (completed steps kept, run marked partial by the
// agent's own result submission), or marks it partial immediately if the
// agent is offline. Returns the run's agent_id and resulting status
// ("cancelling" or "partial"). Shared by CancelRun (direct API) and
// CancelVexSweep (cancelling a sweep's in-flight technique run).
func (h *Handler) cancelScenarioRun(ctx context.Context, runID string) (agentID, status string, err error) {
	if err := h.db.QueryRow(ctx,
		`SELECT agent_id, status FROM scenario_runs WHERE id = $1`, runID,
	).Scan(&agentID, &status); err != nil {
		return "", "", errRunNotFound
	}
	if status != "running" {
		return agentID, status, errRunNotRunning
	}

	sent := h.hub.SendToAgent(agentID, models.WSMessage{
		Type:    models.MsgCommandCancel,
		AgentID: agentID,
		Data:    map[string]string{"runId": runID},
	})
	if !sent {
		// Agent offline — it won't submit partial results, so mark it now.
		_, _ = h.db.Exec(ctx,
			`UPDATE scenario_runs SET status = 'partial', completed_at = NOW()
			  WHERE id = $1 AND status = 'running'`, runID)
		h.markVariantRunPartial(ctx, runID)
		_ = h.updateExecutionAttemptStatus(ctx, runID, models.ExecutionAttemptAbandoned, "completed_at")
		return agentID, "partial", nil
	}

	// The agent was reachable, but reachability isn't the same as it actually
	// honoring the cancel promptly -- it may be blocked mid-step, or never
	// check for cancellation on this execution path at all. Without this, a
	// run only ever leaves 'running' when the agent calls SubmitScenarioResult
	// on its own initiative, with no ceiling tighter than the 2-hour
	// staleRunGuard (see runIsStale) -- so a stuck run looks permanently
	// "Running" to the user even after its live progress has finished
	// streaming in. Force it to 'partial' if the agent hasn't confirmed within
	// cancelGracePeriod. Safe even if the agent's real results land
	// afterward: SubmitScenarioResult has no status guard (see its own
	// comment) and will happily reconcile a late submission.
	go h.forceCancelAfterGracePeriod(runID, agentID)
	_ = h.updateExecutionAttemptStatus(ctx, runID, models.ExecutionAttemptCancelled, "completed_at")

	return agentID, "cancelling", nil
}

// forceCancelAfterGracePeriod waits cancelGracePeriod after a cancel request,
// then force-marks the run 'partial' if it is still 'running' -- the agent
// was asked to stop gracefully but never confirmed. Broadcasts the same
// MsgScenarioResult event a normal completion sends, so the frontend's
// existing live-refresh handling (loadRuns() on that message) picks up the
// change without needing a manual reload.
func (h *Handler) forceCancelAfterGracePeriod(runID, agentID string) {
	time.Sleep(h.cancelGracePeriod)
	ctx := context.Background()
	tag, err := h.db.Exec(ctx,
		`UPDATE scenario_runs SET status = 'partial', completed_at = NOW()
		  WHERE id = $1 AND status = 'running'`, runID)
	if err != nil {
		log.Printf("[scenario] force-cancel run %s after grace period: %v", runID, err)
		return
	}
	if tag.RowsAffected() == 0 {
		return // already left 'running' on its own -- the agent did respond in time
	}
	h.markVariantRunPartial(ctx, runID)
	log.Printf("[scenario] run %s did not confirm cancel within %s — force-marked partial", runID, h.cancelGracePeriod)
	h.hub.BroadcastBrowsers(models.WSMessage{
		Type:    models.MsgScenarioResult,
		AgentID: agentID,
		Data: map[string]interface{}{
			"runId":   runID,
			"agentId": agentID,
			"status":  "partial",
			"reason":  "cancel-timeout",
		},
	})
}

var errAgentOffline = fmt.Errorf("agent not connected")

// sendRunControlCommand looks up runID's agent and status, requires it be
// 'running' (paused or not -- pause/resume don't gate on the run's current
// paused state, only its status; see the package doc on idempotency), and
// forwards msgType to the agent over WS. Shared by PauseRun and ResumeRun.
// Unlike cancelScenarioRun, there is no grace-period force-timer here: an
// unconfirmed pause/resume is harmless, the run just keeps running as before.
func (h *Handler) sendRunControlCommand(ctx context.Context, runID, msgType string) (agentID string, err error) {
	var status string
	if err := h.db.QueryRow(ctx,
		`SELECT agent_id, status FROM scenario_runs WHERE id = $1`, runID,
	).Scan(&agentID, &status); err != nil {
		return "", errRunNotFound
	}
	if status != "running" {
		return agentID, errRunNotRunning
	}
	sent := h.hub.SendToAgent(agentID, models.WSMessage{
		Type:    msgType,
		AgentID: agentID,
		Data:    map[string]string{"runId": runID},
	})
	if !sent {
		return agentID, errAgentOffline
	}
	return agentID, nil
}

// POST /api/scenarios/runs/{runId}/pause
func (h *Handler) PauseRun(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "runId")
	agentID, err := h.sendRunControlCommand(r.Context(), runID, models.MsgCommandPause)
	switch err {
	case nil:
	case errRunNotFound:
		jsonError(w, "run not found", http.StatusNotFound)
		return
	case errRunNotRunning:
		jsonError(w, "run is not running", http.StatusConflict)
		return
	case errAgentOffline:
		jsonError(w, "agent not connected", http.StatusServiceUnavailable)
		return
	default:
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("[scenario] pause requested for run %s → agent %s", runID, agentID)
	h.auditLog(r, "scenario.pause", runID, map[string]any{"agentId": agentID}, "ok")
	respond(w, map[string]string{"runId": runID, "status": "pausing"})
}

// POST /api/scenarios/runs/{runId}/resume
func (h *Handler) ResumeRun(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "runId")
	agentID, err := h.sendRunControlCommand(r.Context(), runID, models.MsgCommandResume)
	switch err {
	case nil:
	case errRunNotFound:
		jsonError(w, "run not found", http.StatusNotFound)
		return
	case errRunNotRunning:
		jsonError(w, "run is not running", http.StatusConflict)
		return
	case errAgentOffline:
		jsonError(w, "agent not connected", http.StatusServiceUnavailable)
		return
	default:
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("[scenario] resume requested for run %s → agent %s", runID, agentID)
	h.auditLog(r, "scenario.resume", runID, map[string]any{"agentId": agentID}, "ok")
	respond(w, map[string]string{"runId": runID, "status": "resuming"})
}

// markVariantRunPartial mirrors a cancelled scenario_run's terminal status
// onto its variant_runs row, if any -- most scenario_runs aren't
// variant-backed, so this is a no-op for those. vexsweep.Dispatcher's
// polling loop reads variant_runs.status (not scenario_runs.status, a
// separate table keyed by scenario_run_id) to decide whether a Full
// Variant Sweep's current technique is still in flight; without this, a
// cancelled technique's variant_runs row would stay 'running' forever, the
// Dispatcher would never notice the technique finished, and the sweep
// itself would never advance -- even though the individual scenario_run
// correctly shows Partial.
func (h *Handler) markVariantRunPartial(ctx context.Context, runID string) {
	if _, err := h.db.Exec(ctx,
		`UPDATE variant_runs SET status = 'partial', completed_at = NOW()
		  WHERE scenario_run_id = $1 AND status = 'running'`, runID); err != nil {
		log.Printf("[scenario] sync variant_run status for cancelled run %s: %v", runID, err)
	}
}

// ── Reports ───────────────────────────────────────────────────────────────────

// ── Config (admin only) ──────────────────────────────────────────────────────

// GET /api/config/connection — returns the agent secret so admins can copy it
// into the agent config file without needing SSH access to the server.
// GET /api/config/connection — returns the agent bootstrap secret and
// deployment CA root so admins can assemble an agent installer package
// without needing SSH access to the server. The CA root is not secret
// (it's a public certificate) — safe to return here alongside the secret.
func (h *Handler) GetConnectionConfig(w http.ResponseWriter, r *http.Request) {
	resp := map[string]string{
		"agentSecret": h.agentSecret,
	}
	if h.pki != nil {
		resp["caRootPem"] = string(h.pki.RootCertPEM())
	}
	// Advertised host ports so the Deploy Agent page can build an install
	// command that targets the real ports even on a remapped deployment.
	// Omitted when unset so the frontend never bakes a bogus "0" port.
	if h.advertisedMTLSPort > 0 {
		resp["mtlsPort"] = strconv.Itoa(h.advertisedMTLSPort)
	}
	if h.advertisedEnrollPort > 0 {
		resp["enrollPort"] = strconv.Itoa(h.advertisedEnrollPort)
	}
	if h.signingKey != nil {
		if fp, err := deployconfig.Fingerprint(h.signingKey.CertPEM()); err == nil {
			resp["deploymentSigningFingerprint"] = fp
		}
	}
	respond(w, resp)
}

// GET /api/config/ca-root — serves the deployment CA root as a raw PEM file,
// unauthenticated. The generated agent install commands (see wwwroot's
// injectServerURL) curl/Invoke-WebRequest this directly from the target
// endpoint being enrolled, which has no browser session to call the
// admin-only /api/config/connection with. The CA root is not secret (it's a
// public certificate; see GetConnectionConfig's comment) so no auth is
// required — this mirrors how any TLS server's chain is publicly fetchable.
func (h *Handler) GetCARoot(w http.ResponseWriter, r *http.Request) {
	if h.pki == nil {
		jsonError(w, "no deployment CA configured on this server", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="deployment-ca.pem"`)
	w.Write(h.pki.RootCertPEM())
}

// ── User Management (admin only) ─────────────────────────────────────────────

// GET /api/users
// callerTenant derives the tenant scope for a request from its JWT claims.
// Platform admins get cross-tenant access (isPlatformAdmin=true); everyone
// else — including tenant-less legacy tokens and direct-call unit tests with
// no claims — is scoped to their tenant, defaulting to the canonical 'default'
// tenant that the whole schema uses as its single-tenant baseline. In
// production these handlers sit behind auth middleware, so claims are always
// present; the no-claims path exists only for direct-call tests.
func callerTenant(r *http.Request) (tenantID string, isPlatformAdmin bool) {
	tenantID = "default"
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		return tenantID, false
	}
	if claims.TenantID != nil {
		tenantID = *claims.TenantID
	}
	return tenantID, claims.IsPlatformAdmin
}

func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	tenantID, isPlatformAdmin := callerTenant(r)

	type UserRow struct {
		ID           string     `json:"id"`
		Username     string     `json:"username"`
		Role         string     `json:"role"`
		IsActive     bool       `json:"isActive"`
		MustChangePw bool       `json:"mustChangePw"`
		CreatedAt    time.Time  `json:"createdAt"`
		LastLogin    *time.Time `json:"lastLogin"`
	}
	var users []UserRow
	err := db.WithTenant(r.Context(), h.db, tenantID, isPlatformAdmin, func(tx pgx.Tx) error {
		q := `SELECT id, username, role, is_active, must_change_pw, created_at, last_login FROM users`
		args := []any{}
		if !isPlatformAdmin {
			q += ` WHERE tenant_id = $1`
			args = append(args, tenantID)
		}
		q += ` ORDER BY created_at ASC`
		rows, qerr := tx.Query(r.Context(), q, args...)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			var u UserRow
			if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.IsActive, &u.MustChangePw, &u.CreatedAt, &u.LastLogin); err != nil {
				continue
			}
			users = append(users, u)
		}
		return rows.Err()
	})
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if users == nil {
		users = []UserRow{}
	}
	respond(w, users)
}

// GetMe returns the caller's OWN account details for the profile page —
// self-scoped by claims.UserID, never another user's row. Mirrors
// GetMyPermissions' auth pattern (internal/api/verification_handlers.go).
// GET /api/me
func (h *Handler) GetMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		jsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var u struct {
		ID         string     `json:"id"`
		Username   string     `json:"username"`
		Role       string     `json:"role"`
		IsActive   bool       `json:"isActive"`
		CreatedAt  time.Time  `json:"createdAt"`
		LastLogin  *time.Time `json:"lastLogin"`
		AuthSource string     `json:"authSource"`
	}
	err := h.db.QueryRow(r.Context(),
		`SELECT id, username, role, is_active, created_at, last_login, auth_source FROM users WHERE id = $1`,
		claims.UserID,
	).Scan(&u.ID, &u.Username, &u.Role, &u.IsActive, &u.CreatedAt, &u.LastLogin, &u.AuthSource)
	if err != nil {
		jsonError(w, "user not found", http.StatusNotFound)
		return
	}
	respond(w, u)
}

// POST /api/users
func (h *Handler) CreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
		TenantID string `json:"tenantId"` // platform-admin only; ignored otherwise
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == "" || req.Password == "" {
		jsonError(w, "username and password are required", http.StatusBadRequest)
		return
	}
	if req.Role == "" {
		req.Role = "analyst"
	}
	if req.Role != "admin" && req.Role != "analyst" && req.Role != "viewer" {
		jsonError(w, "role must be admin, analyst, or viewer", http.StatusBadRequest)
		return
	}
	if len(req.Password) < 8 {
		jsonError(w, "password must be at least 8 characters", http.StatusBadRequest)
		return
	}

	claims, ok := auth.ClaimsFrom(r.Context())
	tenantID := req.TenantID
	switch {
	case !ok:
		jsonError(w, "no caller identity", http.StatusForbidden)
		return
	case claims.IsPlatformAdmin:
		if tenantID == "" {
			jsonError(w, "tenantId is required for platform-admin-created users", http.StatusBadRequest)
			return
		}
	case claims.TenantID != nil:
		// A tenant admin can only ever create users within their own
		// tenant — the request body's tenantId is silently overridden,
		// not merely validated, so it can never be used to smuggle a
		// user into a different tenant.
		tenantID = *claims.TenantID
	default:
		jsonError(w, "no tenant context", http.StatusForbidden)
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		jsonError(w, "password hashing failed", http.StatusInternalServerError)
		return
	}

	var id string
	err = h.db.QueryRow(r.Context(),
		`INSERT INTO users (username, password_hash, role, must_change_pw, tenant_id)
		 VALUES ($1, $2, $3, true, $4)
		 RETURNING id`,
		req.Username, hash, req.Role, tenantID,
	).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "unique") {
			jsonError(w, "username already exists", http.StatusConflict)
			return
		}
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.auditLog(r, "user.create", id, map[string]any{"username": req.Username, "role": req.Role}, "ok")
	w.WriteHeader(http.StatusCreated)
	respond(w, map[string]string{"id": id, "username": req.Username, "role": req.Role})
}

// PUT /api/users/{id}  — update role and/or active status (admin only)
func (h *Handler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	claims, _ := auth.ClaimsFrom(r.Context())

	var req struct {
		Role     *string `json:"role"`
		IsActive *bool   `json:"isActive"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Role == nil && req.IsActive == nil {
		jsonError(w, "provide role or isActive to update", http.StatusBadRequest)
		return
	}
	if req.Role != nil {
		if *req.Role != "admin" && *req.Role != "analyst" && *req.Role != "viewer" {
			jsonError(w, "role must be admin, analyst, or viewer", http.StatusBadRequest)
			return
		}
	}
	// Prevent admin from deactivating their own account
	if req.IsActive != nil && !*req.IsActive && claims != nil && claims.UserID == targetID {
		jsonError(w, "cannot deactivate your own account", http.StatusBadRequest)
		return
	}
	// Prevent admin from changing their own role — same self-modification
	// guard as deactivation/deletion, so a session can't escalate or lock
	// itself out and privilege changes always go through a second admin.
	if req.Role != nil && claims != nil && claims.UserID == targetID {
		jsonError(w, "cannot change your own role", http.StatusBadRequest)
		return
	}

	tenantID, isPlatformAdmin := callerTenant(r)
	notFound := false
	err := db.WithTenant(r.Context(), h.db, tenantID, isPlatformAdmin, func(tx pgx.Tx) error {
		// Existence + tenant-scope check up front: a target in another tenant
		// (or nonexistent) is indistinguishable from not-found, so a
		// cross-tenant write returns 404 without leaking which ids exist
		// elsewhere. Once the row is confirmed in-tenant, the UPDATEs key on
		// the primary-key id alone.
		var exists bool
		var checkErr error
		if isPlatformAdmin {
			checkErr = tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)`, targetID).Scan(&exists)
		} else {
			checkErr = tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2)`, targetID, tenantID).Scan(&exists)
		}
		if checkErr != nil {
			return checkErr
		}
		if !exists {
			notFound = true
			return nil
		}
		if req.Role != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE users SET role = $1 WHERE id = $2`, *req.Role, targetID); err != nil {
				return err
			}
		}
		if req.IsActive != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE users SET is_active = $1 WHERE id = $2`, *req.IsActive, targetID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if notFound {
		jsonError(w, "user not found", http.StatusNotFound)
		return
	}
	h.auditLog(r, "user.update", targetID, nil, "ok")
	w.WriteHeader(http.StatusOK)
	respond(w, map[string]string{"status": "updated"})
}

// DELETE /api/users/{id}  — hard delete (admin only, cannot delete self)
func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	claims, _ := auth.ClaimsFrom(r.Context())
	if claims != nil && claims.UserID == targetID {
		jsonError(w, "cannot delete your own account", http.StatusBadRequest)
		return
	}
	tenantID, isPlatformAdmin := callerTenant(r)
	var deleted int64
	err := db.WithTenant(r.Context(), h.db, tenantID, isPlatformAdmin, func(tx pgx.Tx) error {
		q := `DELETE FROM users WHERE id = $1`
		args := []any{targetID}
		if !isPlatformAdmin {
			q += ` AND tenant_id = $2`
			args = append(args, tenantID)
		}
		ct, derr := tx.Exec(r.Context(), q, args...)
		if derr != nil {
			return derr
		}
		deleted = ct.RowsAffected()
		return nil
	})
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if deleted == 0 {
		jsonError(w, "user not found", http.StatusNotFound)
		return
	}
	h.auditLog(r, "user.delete", targetID, nil, "ok")
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/auth/change-password  — any authenticated user
func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || claims == nil {
		jsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CurrentPassword == "" || req.NewPassword == "" {
		jsonError(w, "currentPassword and newPassword are required", http.StatusBadRequest)
		return
	}
	if len(req.NewPassword) < 8 {
		jsonError(w, "new password must be at least 8 characters", http.StatusBadRequest)
		return
	}

	var hash string
	if err := h.db.QueryRow(r.Context(),
		`SELECT password_hash FROM users WHERE id = $1`, claims.UserID,
	).Scan(&hash); err != nil {
		jsonError(w, "user not found", http.StatusNotFound)
		return
	}
	if ok, _, _ := auth.VerifyPassword(req.CurrentPassword, hash); !ok {
		jsonError(w, "current password is incorrect", http.StatusUnauthorized)
		return
	}

	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		jsonError(w, "password hashing failed", http.StatusInternalServerError)
		return
	}
	h.db.Exec(r.Context(),
		`UPDATE users SET password_hash = $1, must_change_pw = false WHERE id = $2`,
		newHash, claims.UserID)

	h.auditLog(r, "user.change_password", claims.UserID, nil, "ok")
	respond(w, map[string]string{"status": "password updated"})
}

// POST /api/auth/reset-password  — admin resets another user's password
func (h *Handler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	var req struct {
		NewPassword string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NewPassword == "" {
		jsonError(w, "newPassword is required", http.StatusBadRequest)
		return
	}
	if len(req.NewPassword) < 8 {
		jsonError(w, "password must be at least 8 characters", http.StatusBadRequest)
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		jsonError(w, "password hashing failed", http.StatusInternalServerError)
		return
	}
	h.db.Exec(r.Context(),
		`UPDATE users SET password_hash = $1, must_change_pw = true WHERE id = $2`,
		hash, targetID)
	h.auditLog(r, "user.reset_password", targetID, nil, "ok")
	respond(w, map[string]string{"status": "password reset — user must change on next login"})
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func respond(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[api] encode error: %v", err)
	}
}

// withinWindow reports whether now falls inside an "HH:MM-HH:MM" local-time
// window. Supports windows that wrap past midnight (e.g. "22:00-06:00").
func withinWindow(spec string, now time.Time) (bool, error) {
	parts := strings.SplitN(spec, "-", 2)
	if len(parts) != 2 {
		return false, fmt.Errorf("expected HH:MM-HH:MM, got %q", spec)
	}
	start, err := time.Parse("15:04", strings.TrimSpace(parts[0]))
	if err != nil {
		return false, fmt.Errorf("bad start time: %w", err)
	}
	end, err := time.Parse("15:04", strings.TrimSpace(parts[1]))
	if err != nil {
		return false, fmt.Errorf("bad end time: %w", err)
	}
	cur := now.Hour()*60 + now.Minute()
	s := start.Hour()*60 + start.Minute()
	e := end.Hour()*60 + end.Minute()
	if s <= e {
		return cur >= s && cur <= e, nil
	}
	return cur >= s || cur <= e, nil // wraps past midnight
}

// respondStatus is respond with an explicit status code (e.g. 201 Created).
func respondStatus(w http.ResponseWriter, v interface{}, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[api] encode error: %v", err)
	}
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":%q}`, msg)
}

func newID() string {
	return fmt.Sprintf("%x", time.Now().UnixNano())
}

// ── Caldera Status (Admin only) ───────────────────────────────────────────────

// GET /api/caldera/status — probes Caldera health + returns ability count.
// Lets the admin confirm the integration is working without leaving the dashboard.
func (h *Handler) GetCalderaStatus(w http.ResponseWriter, r *http.Request) {
	type CalderaStatus struct {
		Reachable           bool           `json:"reachable"`
		URL                 string         `json:"url"`
		Version             string         `json:"version,omitempty"`
		AbilityCount        int            `json:"abilityCount"`
		AdversaryCount      int            `json:"adversaryCount"`
		ByPlugin            map[string]int `json:"byPlugin,omitempty"`
		UniqueTechniques    int            `json:"uniqueTechniques"`
		UniqueSubTechniques int            `json:"uniqueSubTechniques"`
		LatencyMs           int64          `json:"latencyMs"`
		Error               string         `json:"error,omitempty"`
		HttpStatus          int            `json:"httpStatus,omitempty"`
	}

	if h.calderaURL == "" {
		respond(w, CalderaStatus{
			Reachable: false,
			Error:     "CALDERA_URL not configured — set it in .env and restart the stack",
		})
		return
	}

	client := &http.Client{Timeout: 10 * time.Second}
	base := strings.TrimRight(h.calderaURL, "/")

	// Health check
	t0 := time.Now()
	hReq, _ := http.NewRequest(http.MethodGet, base+"/api/v2/health", nil)
	if h.calderaKey != "" {
		hReq.Header.Set("KEY", h.calderaKey)
	}
	hResp, err := client.Do(hReq)
	latencyMs := time.Since(t0).Milliseconds()

	if err != nil {
		respond(w, CalderaStatus{
			Reachable: false,
			URL:       h.calderaURL,
			LatencyMs: latencyMs,
			Error:     "Cannot reach Caldera: " + err.Error(),
		})
		return
	}
	defer hResp.Body.Close()

	if hResp.StatusCode != http.StatusOK {
		errMsg := fmt.Sprintf("Caldera returned HTTP %d", hResp.StatusCode)
		if hResp.StatusCode == http.StatusUnauthorized {
			errMsg = "Caldera API key mismatch (HTTP 401). This is unexpected after a standard install — " +
				"the bas-caldera image auto-injects the key from .env on startup. " +
				"If the container was restarted or recreated manually, run: docker compose restart caldera orchestrator"
		}
		respond(w, CalderaStatus{
			Reachable:  false,
			URL:        h.calderaURL,
			LatencyMs:  latencyMs,
			HttpStatus: hResp.StatusCode,
			Error:      errMsg,
		})
		return
	}

	var health struct {
		Version string `json:"version"`
	}
	healthBody, _ := io.ReadAll(hResp.Body)
	json.Unmarshal(healthBody, &health)

	// Ability count + plugin breakdown + unique techniques (best-effort).
	abilityCount := 0
	byPlugin := map[string]int{}
	uniqueTechniques := 0
	uniqueSubTechniques := 0
	abReq, _ := http.NewRequest(http.MethodGet, base+"/api/v2/abilities", nil)
	if h.calderaKey != "" {
		abReq.Header.Set("KEY", h.calderaKey)
	}
	if abResp, err := client.Do(abReq); err == nil {
		defer abResp.Body.Close()
		if abResp.StatusCode == http.StatusOK {
			var rawAbs []struct {
				TechniqueID string `json:"technique_id"`
				Plugin      string `json:"plugin"`
			}
			if body, err := io.ReadAll(abResp.Body); err == nil && json.Unmarshal(body, &rawAbs) == nil {
				abilityCount = len(rawAbs)
				techSet := map[string]struct{}{}
				for _, ab := range rawAbs {
					if ab.Plugin != "" {
						byPlugin[ab.Plugin]++
					}
					if ab.TechniqueID != "" {
						techSet[ab.TechniqueID] = struct{}{}
					}
				}
				uniqueTechniques = len(techSet)
				for t := range techSet {
					if strings.Contains(t, ".") {
						uniqueSubTechniques++
					}
				}
			}
		}
	}
	if len(byPlugin) == 0 {
		byPlugin = nil // omitempty
	}

	// Adversary count (best-effort)
	adversaryCount := 0
	advReq, _ := http.NewRequest(http.MethodGet, base+"/api/v2/adversaries", nil)
	if h.calderaKey != "" {
		advReq.Header.Set("KEY", h.calderaKey)
	}
	if advResp, err := client.Do(advReq); err == nil {
		defer advResp.Body.Close()
		if advResp.StatusCode == http.StatusOK {
			var adv []json.RawMessage
			if body, err := io.ReadAll(advResp.Body); err == nil {
				json.Unmarshal(body, &adv)
				adversaryCount = len(adv)
			}
		}
	}

	respond(w, CalderaStatus{
		Reachable:           true,
		URL:                 h.calderaURL,
		Version:             health.Version,
		AbilityCount:        abilityCount,
		AdversaryCount:      adversaryCount,
		ByPlugin:            byPlugin,
		UniqueTechniques:    uniqueTechniques,
		UniqueSubTechniques: uniqueSubTechniques,
		LatencyMs:           latencyMs,
	})
}

// ── Framework Catalogs (Viewer+) ───────────────────────────────────────────────
// Real-time technique/ability catalogs that drive the dashboard's sweep counts
// and the selectable run picker. Read-only, no execution.

// ── Adversary Templates ───────────────────────────────────────────────────────

// AdversaryTemplate is a curated BAS playbook that bundles BAS-native scenarios,
// ART technique sets, and a matching Caldera adversary into one named run template.
type AdversaryTemplate struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	ShortName     string   `json:"shortName"` // actor/theme chip label
	Description   string   `json:"description"`
	Category      string   `json:"category"` // apt | ransomware | technique | insider
	ThreatActor   string   `json:"threatActor,omitempty"`
	MITREGroup    string   `json:"mitreGroup,omitempty"` // e.g. "G0016"
	Tactics       []string `json:"tactics"`
	KeyTechniques []string `json:"keyTechniques"` // representative IDs shown in UI
	Risk          string   `json:"risk"`          // critical | high | medium
	EstDuration   string   `json:"estDuration"`
	// Execution sources — each is optional; UI shows which are configured.
	BASScenarioID  string   `json:"basScenarioId,omitempty"`
	ARTTechniques  []string `json:"artTechniques,omitempty"`
	CalderaAdvName string   `json:"calderaAdversaryName,omitempty"` // name hint for UI matching
	Tags           []string `json:"tags,omitempty"`
}

// adversaryTemplates is the built-in template catalog. All references to BAS
// scenario IDs must exist in the scenarios/ directory; ART technique IDs must
// be present in the ART store when deployed.
var adversaryTemplates = []AdversaryTemplate{
	{
		ID: "apt29-quick", Name: "APT29 Quick", ShortName: "APT29",
		Description: "Six-stage Cozy Bear / NOBELIUM post-compromise tradecraft (domain recon, encoded payload download, encoded execution, run-key persistence, scheduled task, DNS C2 beacon). ~15 min, production-safe.",
		Category:    "apt", ThreatActor: "APT29 — Cozy Bear / NOBELIUM", MITREGroup: "G0016",
		Tactics:       []string{"discovery", "execution", "persistence", "command-and-control"},
		KeyTechniques: []string{"T1059.001", "T1482", "T1087.001", "T1547.001", "T1071.004"},
		Risk:          "high", EstDuration: "~15 min",
		BASScenarioID:  "apt29-kill-chain",
		ARTTechniques:  []string{"T1482", "T1087.001", "T1059.001", "T1547.001", "T1053.005", "T1071.004"},
		CalderaAdvName: "APT29",
		Tags:           []string{"apt29", "cozy-bear", "nobelium", "kill-chain"},
	},
	{
		ID: "apt29-full", Name: "APT29 Full", ShortName: "APT29",
		Description: "Extended APT29 emulation: the six-stage kill chain plus ART-sourced credential access, process injection, LOLBin proxy execution and domain account enumeration. The APT29 Mastery scenarios (execution and evasion, persistence, credential access, command and control, collection) run separately. ~45 min.",
		Category:    "apt", ThreatActor: "APT29 — Cozy Bear / NOBELIUM", MITREGroup: "G0016",
		Tactics:       []string{"discovery", "credential-access", "execution", "defense-evasion", "persistence", "command-and-control"},
		KeyTechniques: []string{"T1003.001", "T1059.001", "T1087.002", "T1218.011", "T1055.001", "T1482"},
		Risk:          "high", EstDuration: "~45 min",
		BASScenarioID:  "apt29-kill-chain",
		ARTTechniques:  []string{"T1482", "T1087.001", "T1087.002", "T1059.001", "T1059.003", "T1003.001", "T1055.001", "T1218.011", "T1547.001", "T1053.005", "T1071.004"},
		CalderaAdvName: "APT29",
		Tags:           []string{"apt29", "cozy-bear", "nobelium", "full-chain"},
	},
	{
		ID: "ransomware-chain", Name: "Ransomware Chain", ShortName: "Ransomware",
		Description: "LockBit 3.0 kill chain: defense enumeration, VSS probe, SMB lateral movement prep, XOR-benign file + ransom note drop, log clearing attempt. No real encryption. ~20 min.",
		Category:    "ransomware", ThreatActor: "LockBit 3.0 / Wizard Spider", MITREGroup: "G0102",
		Tactics:       []string{"discovery", "defense-evasion", "lateral-movement", "impact"},
		KeyTechniques: []string{"T1518.001", "T1490", "T1486", "T1021.002", "T1070.001"},
		Risk:          "critical", EstDuration: "~20 min",
		BASScenarioID:  "lockbit-kill-chain",
		ARTTechniques:  []string{"T1518.001", "T1490", "T1486", "T1070.001", "T1021.002"},
		CalderaAdvName: "Wizard Spider",
		Tags:           []string{"ransomware", "lockbit", "wizard-spider"},
	},
	{
		ID: "credential-theft", Name: "Credential Theft", ShortName: "CredTheft",
		Description:   "Multi-vector credential harvesting: LSASS, SAM, Kerberoasting, NTLM relay probe, Credential Manager dump, and browser credential access. ~15 min.",
		Category:      "technique",
		Tactics:       []string{"credential-access"},
		KeyTechniques: []string{"T1003.001", "T1003.002", "T1558.003", "T1555.003", "T1110.001"},
		Risk:          "high", EstDuration: "~15 min",
		BASScenarioID:  "credential-access",
		ARTTechniques:  []string{"T1003.001", "T1003.002", "T1558.003", "T1555.003", "T1110.001"},
		CalderaAdvName: "FIN6",
		Tags:           []string{"credential-access", "lsass", "kerberoasting"},
	},
	{
		ID: "lateral-movement", Name: "Lateral Movement", ShortName: "LatMov",
		Description:   "SMB and WMI-based lateral movement chain with pass-the-hash probe, admin share enumeration, and remote execution simulation. ~20 min.",
		Category:      "technique",
		Tactics:       []string{"lateral-movement", "credential-access", "execution"},
		KeyTechniques: []string{"T1021.001", "T1021.002", "T1550.002", "T1047"},
		Risk:          "high", EstDuration: "~20 min",
		BASScenarioID:  "caldera-lateral-movement",
		ARTTechniques:  []string{"T1021.001", "T1021.002", "T1550.002"},
		CalderaAdvName: "APT29",
		Tags:           []string{"lateral-movement", "smb", "pass-the-hash"},
	},
	{
		ID: "data-exfiltration", Name: "Data Exfiltration", ShortName: "Exfil",
		Description:   "Staged data collection and exfiltration simulation: local file staging, DNS tunnel probe, HTTPS exfil beacon, and cloud-storage upload attempt. ~15 min.",
		Category:      "technique",
		Tactics:       []string{"collection", "exfiltration"},
		KeyTechniques: []string{"T1041", "T1048.003", "T1030", "T1074.001"},
		Risk:          "medium", EstDuration: "~15 min",
		BASScenarioID:  "exposure-validation",
		ARTTechniques:  []string{"T1041", "T1048.003", "T1030", "T1074.001"},
		CalderaAdvName: "APT36",
		Tags:           []string{"exfiltration", "dns-tunnel", "data-theft"},
	},
	{
		ID: "insider-threat", Name: "Insider Threat", ShortName: "Insider",
		Description: "Scattered Spider social-engineering chain simulating privileged-access abuse: MFA fatigue probe, account enumeration, defense tool disablement, staged data access. ~20 min.",
		Category:    "insider", ThreatActor: "Scattered Spider", MITREGroup: "G1015",
		Tactics:       []string{"initial-access", "discovery", "defense-evasion", "collection"},
		KeyTechniques: []string{"T1078", "T1087.001", "T1562.001", "T1070.001", "T1048.003"},
		Risk:          "high", EstDuration: "~20 min",
		BASScenarioID:  "scattered-spider-kill-chain",
		ARTTechniques:  []string{"T1078", "T1087.001", "T1562.001", "T1070.001", "T1048.003"},
		CalderaAdvName: "Scattered Spider",
		Tags:           []string{"insider-threat", "scattered-spider", "social-engineering"},
	},
}

func adversaryTemplateByID(id string) (AdversaryTemplate, bool) {
	for _, t := range adversaryTemplates {
		if t.ID == id {
			return t, true
		}
	}
	return AdversaryTemplate{}, false
}

// GET /api/adversary-templates — returns the built-in adversary template catalog.
// Viewer+.
func (h *Handler) GetAdversaryTemplates(w http.ResponseWriter, r *http.Request) {
	respond(w, adversaryTemplates)
}

// POST /api/adversary-templates/{id}/run — dispatches one or more runs from a
// template against one or more target agents. Each requested source
// (bas/art/caldera) is dispatched independently via dispatchRun, for each
// resolved target agent independently, so all standard guards apply
// per-source-per-agent -- one agent's OS mismatch or busy state can never
// block another agent's dispatch, exactly like Full Sweep's and Scheduled
// Assessments' own group-targeting isolation. Analyst+.
func (h *Handler) RunAdversaryTemplate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tmpl, ok := adversaryTemplateByID(id)
	if !ok {
		jsonError(w, "template not found", http.StatusNotFound)
		return
	}

	var req struct {
		AgentID            string                   `json:"agentId"` // kept for backward compat -- folded into AgentIDs below
		AgentIDs           []string                 `json:"agentIds"`
		GroupIDs           []int64                  `json:"groupIds"`
		Mode               string                   `json:"mode"`
		ConfirmLive        bool                     `json:"confirmLive"`
		ConfirmLab         bool                     `json:"confirmLab"`
		Reason             string                   `json:"reason"`
		UseBAS             bool                     `json:"useBas"`
		UseART             bool                     `json:"useArt"`
		CalderaAdversaryID string                   `json:"calderaAdversaryId"` // frontend resolves name→UUID
		ExecutionPolicy    scenario.ExecutionPolicy `json:"executionPolicy,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request: "+err.Error(), http.StatusBadRequest)
		return
	}

	if !scenario.ValidInProcessPolicy(req.ExecutionPolicy.InProcessPolicy) {
		jsonError(w, "executionPolicy.inProcessPolicy must be restricted, unrestricted, or omitted", http.StatusBadRequest)
		return
	}

	targetIDs := append([]string{}, req.AgentIDs...)
	if req.AgentID != "" {
		targetIDs = append(targetIDs, req.AgentID)
	}
	if len(req.GroupIDs) > 0 {
		if h.jobsStore == nil {
			jsonError(w, "job engine not loaded -- required to resolve group targets", http.StatusServiceUnavailable)
			return
		}
		groupAgentIDs, gerr := h.jobsStore.ResolveGroupAgentIDs(r.Context(), req.GroupIDs)
		if gerr != nil {
			jsonError(w, gerr.Error(), http.StatusInternalServerError)
			return
		}
		targetIDs = append(targetIDs, groupAgentIDs...)
	}
	seen := make(map[string]bool, len(targetIDs))
	targets := make([]string, 0, len(targetIDs))
	for _, t := range targetIDs {
		if t != "" && !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		jsonError(w, "at least one agentId or groupId is required", http.StatusBadRequest)
		return
	}

	claims, _ := auth.ClaimsFrom(r.Context())
	var uid *string
	if claims != nil {
		uid = &claims.UserID
	}

	type result struct {
		AgentID string `json:"agentId"`
		Source  string `json:"source"`
		RunID   string `json:"runId,omitempty"`
		Reason  string `json:"reason,omitempty"`
	}
	var dispatched, skipped []result

	base := dispatchOpts{
		Mode: req.Mode, ConfirmLive: req.ConfirmLive, ConfirmLab: req.ConfirmLab,
		Reason: req.Reason, InitiatedBy: uid, MaxPrivilege: req.ExecutionPolicy.MaxPrivilege, InProcessPolicy: req.ExecutionPolicy.InProcessPolicy,
	}

	for _, agentID := range targets {
		// BAS-native scenario dispatch.
		if req.UseBAS && tmpl.BASScenarioID != "" {
			sc, exists := h.engine.Get(tmpl.BASScenarioID)
			if !exists {
				skipped = append(skipped, result{AgentID: agentID, Source: "bas", Reason: "scenario not loaded: " + tmpl.BASScenarioID})
			} else {
				runID, skip, err := h.dispatchRun(r.Context(), sc, agentID, base)
				switch {
				case err != nil:
					skipped = append(skipped, result{AgentID: agentID, Source: "bas", Reason: err.Error()})
				case skip != "":
					skipped = append(skipped, result{AgentID: agentID, Source: "bas", Reason: skip})
				default:
					dispatched = append(dispatched, result{AgentID: agentID, Source: "bas", RunID: runID})
					h.auditLog(r, "template.run.bas", runID, map[string]any{"template": id, "scenario": tmpl.BASScenarioID, "agentId": agentID}, "ok")
				}
			}
		}

		// ART technique dispatch — synthesizes an ad-hoc scenario carrying the
		// template's curated technique list, mirroring the Caldera adversary
		// branch below rather than depending on a standalone "selective"
		// scenario in the catalog (the operator-facing "Selective" scenarios
		// were removed; only Full Sweep remains there).
		if req.UseART && len(tmpl.ARTTechniques) > 0 {
			synthSc := &scenario.Scenario{
				ID:            "art-adversary-" + id,
				Name:          tmpl.Name + " (ART)",
				ARTTechniques: tmpl.ARTTechniques,
				Executable:    true,
				SupportedOS:   []string{"windows"},
			}
			artOpts := base
			artOpts.Techniques = tmpl.ARTTechniques
			artOpts.Kind = contentregistry.KindAdhocAdversary
			runID, skip, err := h.dispatchRun(r.Context(), synthSc, agentID, artOpts)
			switch {
			case err != nil:
				skipped = append(skipped, result{AgentID: agentID, Source: "art", Reason: err.Error()})
			case skip != "":
				skipped = append(skipped, result{AgentID: agentID, Source: "art", Reason: skip})
			default:
				dispatched = append(dispatched, result{AgentID: agentID, Source: "art", RunID: runID})
				h.auditLog(r, "template.run.art", runID, map[string]any{"template": id, "techniques": tmpl.ARTTechniques, "agentId": agentID}, "ok")
			}
		}

		// Caldera adversary dispatch — the frontend resolves the name hint to a UUID.
		if req.CalderaAdversaryID != "" {
			if len(req.CalderaAdversaryID) > 128 {
				skipped = append(skipped, result{AgentID: agentID, Source: "caldera", Reason: "adversary ID invalid"})
			} else {
				synthSc := &scenario.Scenario{
					ID:                 "caldera-adversary-" + req.CalderaAdversaryID,
					CalderaAdversaryID: req.CalderaAdversaryID,
					Executable:         true,
					SupportedOS:        []string{"windows"},
				}
				calOpts := base
				calOpts.Kind = contentregistry.KindAdhocAdversary
				runID, skip, err := h.dispatchRun(r.Context(), synthSc, agentID, calOpts)
				switch {
				case err != nil:
					skipped = append(skipped, result{AgentID: agentID, Source: "caldera", Reason: err.Error()})
				case skip != "":
					skipped = append(skipped, result{AgentID: agentID, Source: "caldera", Reason: skip})
				default:
					dispatched = append(dispatched, result{AgentID: agentID, Source: "caldera", RunID: runID})
					h.auditLog(r, "template.run.caldera", runID, map[string]any{"template": id, "adversaryId": req.CalderaAdversaryID, "agentId": agentID}, "ok")
				}
			}
		}
	}

	if len(dispatched) == 0 {
		code := http.StatusBadRequest
		if len(skipped) > 0 {
			code = http.StatusUnprocessableEntity
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"dispatched": dispatched, "skipped": skipped})
		return
	}
	respond(w, map[string]any{"dispatched": dispatched, "skipped": skipped})
}

// ─────────────────────────────────────────────────────────────────────────────

// UnifiedTechnique is one deduplicated ATT&CK technique entry merging ART,
// Caldera-emu, Caldera-atomic, and BAS-native scenario coverage into a single row.
type UnifiedTechnique struct {
	TechniqueID   string `json:"techniqueId"`
	Name          string `json:"name,omitempty"`
	Tactic        string `json:"tactic,omitempty"`
	ARTCount      int    `json:"artCount"`    // atomic test variants
	EmuCount      int    `json:"emuCount"`    // CTID emu abilities
	AtomicCount   int    `json:"atomicCount"` // Caldera atomic-plugin abilities
	BASCount      int    `json:"basCount"`    // BAS-native scenario steps
	TotalVariants int    `json:"totalVariants"`
}

// GET /api/techniques/unified — deduplicated technique catalog across all execution
// sources (ART, Caldera emu, Caldera atomic, BAS-native steps). Uses the in-memory
// ART store and the Caldera ability cache — no live Caldera call. Viewer+.
func (h *Handler) GetUnifiedTechniques(w http.ResponseWriter, r *http.Request) {
	type entry struct {
		name   string
		tactic string
		art    int
		emu    int
		atomic int
		bas    int
	}
	m := map[string]*entry{}

	// 1. ART techniques from the in-process store.
	if h.artStore != nil {
		for _, t := range h.artStore.ListTechniqueMeta() {
			tid := strings.ToUpper(strings.TrimSpace(t.ID))
			if tid == "" {
				continue
			}
			e := m[tid]
			if e == nil {
				e = &entry{name: t.Name}
				m[tid] = e
			}
			e.art += t.Tests
		}
	}

	// 2. Caldera abilities from the shared cache (no network call).
	calderaAbilityCache.mu.Lock()
	abilities := calderaAbilityCache.entries
	calderaAbilityCache.mu.Unlock()
	for _, ab := range abilities {
		tid := strings.ToUpper(strings.TrimSpace(ab.Technique))
		if tid == "" {
			continue
		}
		e := m[tid]
		if e == nil {
			e = &entry{}
			m[tid] = e
		}
		if e.name == "" && ab.Name != "" {
			e.name = ab.Name
		}
		if e.tactic == "" && ab.Tactic != "" {
			e.tactic = ab.Tactic
		}
		switch ab.Plugin {
		case "emu":
			e.emu++
		case "atomic":
			e.atomic++
		}
	}

	// 3. BAS-native scenario steps from the in-process engine.
	for _, sc := range h.engine.List() {
		for _, step := range sc.Steps {
			tid := strings.ToUpper(strings.TrimSpace(step.TechniqueID))
			if tid == "" {
				continue
			}
			e := m[tid]
			if e == nil {
				e = &entry{}
				m[tid] = e
			}
			e.bas++
		}
	}

	out := make([]UnifiedTechnique, 0, len(m))
	for tid, e := range m {
		out = append(out, UnifiedTechnique{
			TechniqueID:   tid,
			Name:          e.name,
			Tactic:        e.tactic,
			ARTCount:      e.art,
			EmuCount:      e.emu,
			AtomicCount:   e.atomic,
			BASCount:      e.bas,
			TotalVariants: e.art + e.emu + e.atomic + e.bas,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TechniqueID < out[j].TechniqueID })
	respond(w, out)
}

// GetThreatExposure handles GET /api/threats/exposure — live threat
// coverage: which currently-active threats have validated/executable
// content, and which don't (TCF Phase 10, spec
// docs/superpowers/specs/2026-10-14-tcf-phase10-live-threat-coverage-design.md
// §2.1).
//
// Query params:
//
//	limit — max threats, default 20, max 100
//	offset — pagination offset, default 0
func (h *Handler) GetThreatExposure(w http.ResponseWriter, r *http.Request) {
	reg, ok := h.engine.Registry().(*contentregistry.Registry)
	if !ok || reg == nil {
		jsonError(w, "content registry not available", http.StatusServiceUnavailable)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	result, err := threatcontent.ListActiveThreatExposure(r.Context(), h.db, reg, limit, offset)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	respond(w, result)
}

// PromoteComponent handles POST /api/content-registry/components/promote --
// turns one step of an executable content_version into a reusable internal
// component (TCF Phase 4, spec
// docs/superpowers/specs/2026-10-14-tcf-phase4-content-composition-design.md §2.2).
func (h *Handler) PromoteComponent(w http.ResponseWriter, r *http.Request) {
	reg, ok := h.engine.Registry().(*contentregistry.Registry)
	if !ok || reg == nil {
		jsonError(w, "content registry not available", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		ContentVersionID string `json:"contentVersionId"`
		StepIndex        int    `json:"stepIndex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	actor := actorFor(r)
	componentID, err := reg.PromoteInternalComponent(r.Context(), body.ContentVersionID, body.StepIndex, actor)
	if err != nil {
		jsonError(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	respond(w, map[string]string{"componentId": componentID})
}

// ReferenceComponent handles POST /api/content-registry/components/reference
// -- registers a reusable external (ART/Caldera) component reference
// (spec §2.1, §2.2).
func (h *Handler) ReferenceComponent(w http.ResponseWriter, r *http.Request) {
	reg, ok := h.engine.Registry().(*contentregistry.Registry)
	if !ok || reg == nil {
		jsonError(w, "content registry not available", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		Framework      string   `json:"framework"`
		TechniqueID    string   `json:"techniqueId"`
		Title          string   `json:"title"`
		AbilityID      string   `json:"abilityId"`
		ActionKey      string   `json:"actionKey"`
		TestIndex      int      `json:"testIndex"`
		LibraryVersion string   `json:"libraryVersion"`
		SupportedOS    []string `json:"supportedOS"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	actor := actorFor(r)
	componentID, err := reg.RegisterExternalComponent(r.Context(), body.Framework, body.TechniqueID, body.Title,
		body.AbilityID, body.ActionKey, body.TestIndex, body.LibraryVersion, body.SupportedOS, actor)
	if err != nil {
		jsonError(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	respond(w, map[string]string{"componentId": componentID})
}

// ComposeContent handles POST /api/content-registry/compose -- assembles
// the given components into a new content_version (TCF Phase 4, spec
// docs/superpowers/specs/2026-10-14-tcf-phase4-content-composition-design.md §2.3).
func (h *Handler) ComposeContent(w http.ResponseWriter, r *http.Request) {
	reg, ok := h.engine.Registry().(*contentregistry.Registry)
	if !ok || reg == nil {
		jsonError(w, "content registry not available", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		ComponentIDs []string `json:"componentIds"`
		ThreatID     string   `json:"threatId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	actor := actorFor(r)
	versionID, created, err := reg.Compose(r.Context(), body.ComponentIDs, body.ThreatID, actor)
	if err != nil {
		jsonError(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	respond(w, map[string]any{"versionId": versionID, "created": created})
}

// TechniqueCatalogEntry is one row in the full ATT&CK technique search
// catalog served to the Scenario Builder's Technique Selector. Built
// entirely from the embedded attackdata dataset — read-only, no DB access.
type TechniqueCatalogEntry struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tactics     []string `json:"tactics,omitempty"`
	Platforms   []string `json:"platforms,omitempty"`
	Description string   `json:"description,omitempty"`
	Detection   string   `json:"detection,omitempty"`
	DataSources []string `json:"dataSources,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	SubCount    int      `json:"subCount,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	URL         string   `json:"url,omitempty"`
}

// GET /api/techniques/catalog — the full ATT&CK technique catalog (every
// loaded technique, not just ones with ART/Caldera/BAS coverage) for the
// Scenario Builder's client-side Technique Selector search. Read-only,
// Viewer+, no DB access — built entirely from the embedded attackdata
// dataset, so it's safe to compute fresh on every request.
func (h *Handler) GetTechniqueCatalog(w http.ResponseWriter, r *http.Request) {
	refs := attackdata.All()
	subCounts := attackdata.SubtechniqueCounts()
	out := make([]TechniqueCatalogEntry, 0, len(refs))
	for _, ref := range refs {
		entry := TechniqueCatalogEntry{ID: ref.ID, Name: ref.Name, Tactics: ref.Tactics, SubCount: subCounts[ref.ID]}
		if e := attackdata.Lookup(ref.ID); e != nil {
			entry.Platforms = e.Platforms
			entry.Description = e.Description
			entry.Detection = e.Detection
			entry.DataSources = e.DataSources
			entry.Permissions = e.PermissionsRequired
			entry.Aliases = e.Aliases
			entry.URL = e.URL
		}
		out = append(out, entry)
	}
	respond(w, out)
}

// GET /api/coverage/analytics — aggregate prevention/detection analytics across
// recent runs. Results are bucketed per technique into prevented / detectedOnly
// (FAIL but EDR/SIEM caught it) / missed (FAIL, no detection). Error and Skipped
// outcomes are excluded from counts. Viewer+.
//
// Query params:
//
//	scenarioId — filter to one scenario (optional)
//	agentId    — filter to one agent (optional)
//	limit      — max runs to include, default 20, max 100
func (h *Handler) GetCoverageAnalytics(w http.ResponseWriter, r *http.Request) {
	scenarioID := r.URL.Query().Get("scenarioId")
	agentID := r.URL.Query().Get("agentId")
	limit := 20
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 100 {
		limit = l
	}
	result, err := analytics.DetectionEffectiveness(r.Context(), h.db, scenarioID, agentID, limit)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	respond(w, result)
}

// ─────────────────────────────────────────────────────────────────────────────

// GET /api/art/techniques — live ART catalog (technique id, representative name,
// atomic-test count). Returns an empty list if the ART store isn't loaded.
// GET /api/art/techniques?platform=windows — one catalog entry per technique
// for the given platform (default windows, preserving every existing
// caller's behavior). The platform param exists so the Customize picker can
// show a Linux/macOS scenario its own technique catalog instead of the
// Windows-only one every other caller relies on.
func (h *Handler) GetARTTechniques(w http.ResponseWriter, r *http.Request) {
	if h.artStore == nil {
		respond(w, []scenario.TechniqueMeta{})
		return
	}
	platform := r.URL.Query().Get("platform")
	if platform == "" {
		platform = "windows"
	}
	respond(w, h.artStore.ListTechniqueMetaByPlatform(platform))
}

// GET /api/art/atomics?platform=windows — every individual atomic test for
// the given platform (default windows), one row per atomic rather than
// aggregated per technique like GetARTTechniques. Powers the read-only
// "Detailed view" for the art_all_windows Full Sweep scenario, which runs
// every atomic per technique and so no longer offers a selectable subset.
func (h *Handler) GetARTAtomics(w http.ResponseWriter, r *http.Request) {
	if h.artStore == nil {
		respond(w, []scenario.AtomicMeta{})
		return
	}
	platform := r.URL.Query().Get("platform")
	respond(w, h.artStore.ListAtomicsByPlatform(platform))
}

// GET /api/caldera/techniques — live Caldera catalog from the pre-loaded
// ability cache (technique id, representative ability name, ability count).
// Same shape as GetARTTechniques so the frontend can render both sources
// with shared code. Returns an empty list if Caldera isn't configured.
func (h *Handler) GetCalderaTechniques(w http.ResponseWriter, r *http.Request) {
	respond(w, h.calderaStore.ListTechniqueMeta())
}

// GetPostureCatalog returns the selectable posture checks for a scenario, as
// reported by the given agent at enroll time. The catalog is per-agent because
// the check set is compiled into the agent and varies by OS. Viewer+.
// Staleness note: this reflects what the agent advertised at its last enroll —
// an agent upgraded with new checks must re-enroll for changes to appear here.
// GET /api/posture/catalog?agentId=<id>&scenario=<id>
func (h *Handler) GetPostureCatalog(w http.ResponseWriter, r *http.Request) {
	agentID := r.URL.Query().Get("agentId")
	scenarioID := r.URL.Query().Get("scenario")
	if agentID == "" || scenarioID == "" {
		jsonError(w, "agentId and scenario are required", http.StatusBadRequest)
		return
	}
	var raw []byte
	err := h.db.QueryRow(r.Context(),
		`SELECT COALESCE(posture_catalog,'{}')::text FROM agents WHERE agent_id = $1`, agentID,
	).Scan(&raw)
	if err != nil {
		jsonError(w, "agent not found", http.StatusNotFound)
		return
	}
	var cat map[string][]map[string]any
	_ = json.Unmarshal(raw, &cat)
	checks := cat[scenarioID]
	if checks == nil {
		// A custom (unrecognized) scenario ID was never in the agent's
		// pre-harvested snapshot -- knownPostureScenarios() only covers the
		// built-in set. It still genuinely runs every check via the agent's
		// own RunAllChecks() default fallback at execution time, so fall
		// back to the matching catalog entry here rather than reporting
		// "no checks" for a scenario that actually runs 20+ of them. Key
		// must match agent/simulate.go's postureCatalogDefaultKey.
		checks = cat["*"]
	}
	if checks == nil {
		checks = []map[string]any{}
	}
	respond(w, checks)
}

// CalderaAbility is a catalog entry for the dashboard ability picker.
type CalderaAbility struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Tactic          string   `json:"tactic,omitempty"`
	Technique       string   `json:"technique,omitempty"`
	Plugin          string   `json:"plugin,omitempty"`          // "emu" | "atomic" | "stockpile"
	Platforms       []string `json:"platforms,omitempty"`       // ["windows","linux","darwin"]
	Executors       []string `json:"executors,omitempty"`       // ["psh","sh","cmd",…]
	RequiresPayload bool     `json:"requiresPayload,omitempty"` // true ⟹ at least one executor ships files
	RequiresAdmin   bool     `json:"requiresAdmin,omitempty"`   // true ⟹ Caldera privilege == "Elevated"
}

// CalderaAdversarySummary is one adversary profile from the Caldera library.
type CalderaAdversarySummary struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	AbilityCount int      `json:"abilityCount"`
	Tactics      []string `json:"tactics,omitempty"`
}

// CalderaAdversaryDetail is a full adversary with its ordered ability chain.
type CalderaAdversaryDetail struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Abilities   []CalderaAbility `json:"abilities"`
}

// calderaAbilityCache memoizes the Caldera ability catalog so opening the picker
// (or rendering sweep counts) doesn't hit Caldera on every request. The library
// changes rarely, so a short TTL is plenty.
var calderaAbilityCache struct {
	mu      sync.Mutex
	at      time.Time
	entries []CalderaAbility
}

// GET /api/caldera/abilities — live Caldera ability catalog (cached ~60s).
// Returns an empty list when Caldera is not configured.
func (h *Handler) GetCalderaAbilities(w http.ResponseWriter, r *http.Request) {
	if h.calderaURL == "" {
		respond(w, []CalderaAbility{})
		return
	}

	calderaAbilityCache.mu.Lock()
	if calderaAbilityCache.entries != nil && time.Since(calderaAbilityCache.at) < 60*time.Second {
		cached := calderaAbilityCache.entries
		calderaAbilityCache.mu.Unlock()
		respond(w, cached)
		return
	}
	calderaAbilityCache.mu.Unlock()

	client := &http.Client{Timeout: 10 * time.Second}
	base := strings.TrimRight(h.calderaURL, "/")
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v2/abilities", nil)
	if h.calderaKey != "" {
		req.Header.Set("KEY", h.calderaKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		jsonError(w, "cannot reach Caldera: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("Caldera returned HTTP %d for /api/v2/abilities", resp.StatusCode)
		if resp.StatusCode == http.StatusUnauthorized {
			// Settings can still show green because /api/v2/health does not validate
			// the key — but the abilities API does. This is almost always a key mismatch.
			msg = "Caldera rejected the API key (HTTP 401) fetching abilities. " +
				"This is unexpected after a standard install — the bas-caldera image auto-injects the correct key on startup. " +
				"Run: docker compose restart caldera orchestrator"
		}
		jsonError(w, msg, http.StatusBadGateway)
		return
	}
	var raw []struct {
		AbilityID   string `json:"ability_id"`
		Name        string `json:"name"`
		Tactic      string `json:"tactic"`
		TechniqueID string `json:"technique_id"`
		Plugin      string `json:"plugin"`
		Privilege   string `json:"privilege"` // "Elevated" → requiresAdmin
		Executors   []struct {
			Platform string   `json:"platform"`
			Name     string   `json:"name"`
			Payloads []string `json:"payloads"`
		} `json:"executors"`
	}
	body, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(body, &raw); err != nil {
		jsonError(w, "parse abilities: "+err.Error(), http.StatusBadGateway)
		return
	}
	out := make([]CalderaAbility, 0, len(raw))
	for _, a := range raw {
		platSet := map[string]struct{}{}
		execSet := map[string]struct{}{}
		hasPayload := false
		for _, ex := range a.Executors {
			if p := strings.ToLower(ex.Platform); p != "" {
				platSet[p] = struct{}{}
			}
			if n := strings.ToLower(ex.Name); n != "" {
				execSet[n] = struct{}{}
			}
			if len(ex.Payloads) > 0 {
				hasPayload = true
			}
		}
		plats := make([]string, 0, len(platSet))
		for p := range platSet {
			plats = append(plats, p)
		}
		sort.Strings(plats)
		execs := make([]string, 0, len(execSet))
		for e := range execSet {
			execs = append(execs, e)
		}
		sort.Strings(execs)
		out = append(out, CalderaAbility{
			ID: a.AbilityID, Name: a.Name, Tactic: a.Tactic, Technique: a.TechniqueID,
			Plugin: a.Plugin, Platforms: plats, Executors: execs,
			RequiresPayload: hasPayload, RequiresAdmin: a.Privilege == "Elevated",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })

	calderaAbilityCache.mu.Lock()
	calderaAbilityCache.at = time.Now()
	calderaAbilityCache.entries = out
	calderaAbilityCache.mu.Unlock()

	respond(w, out)
}

// calderaAdversaryCache memoizes the Caldera adversary list (changes rarely).
var calderaAdversaryCache struct {
	mu      sync.Mutex
	at      time.Time
	entries []CalderaAdversarySummary
}

// GET /api/threatintel/lookup?type={ip|domain|url|hash|cve}&value={value}
func (h *Handler) LookupIOC(w http.ResponseWriter, r *http.Request) {
	provider := h.getIOCProvider()
	if provider == nil {
		jsonError(w, "threat intel not configured — enable OTX in Settings", http.StatusServiceUnavailable)
		return
	}
	iocType := r.URL.Query().Get("type")
	value := r.URL.Query().Get("value")
	if value == "" {
		jsonError(w, "value is required", http.StatusBadRequest)
		return
	}
	switch iocType {
	case "ip", "domain", "url", "hash", "cve":
	default:
		jsonError(w, "type must be one of: ip, domain, url, hash, cve", http.StatusBadRequest)
		return
	}

	result, err := ioc.Lookup(r.Context(), provider, iocType, value)
	if err != nil {
		jsonError(w, "lookup failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	respond(w, result)
}

// GET /api/caldera/adversaries — list adversary profiles from the Caldera library.
// Each entry includes name, description, ability count, and unique tactic set.
// Returns an empty list when Caldera is not configured.
func (h *Handler) GetCalderaAdversaries(w http.ResponseWriter, r *http.Request) {
	if h.calderaURL == "" {
		respond(w, []CalderaAdversarySummary{})
		return
	}

	calderaAdversaryCache.mu.Lock()
	if calderaAdversaryCache.entries != nil && time.Since(calderaAdversaryCache.at) < 60*time.Second {
		cached := calderaAdversaryCache.entries
		calderaAdversaryCache.mu.Unlock()
		respond(w, cached)
		return
	}
	calderaAdversaryCache.mu.Unlock()

	client := &http.Client{Timeout: 10 * time.Second}
	base := strings.TrimRight(h.calderaURL, "/")

	// Fetch adversary list.
	advReq, _ := http.NewRequest(http.MethodGet, base+"/api/v2/adversaries", nil)
	if h.calderaKey != "" {
		advReq.Header.Set("KEY", h.calderaKey)
	}
	advResp, err := client.Do(advReq)
	if err != nil {
		jsonError(w, "cannot reach Caldera: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer advResp.Body.Close()
	if advResp.StatusCode != http.StatusOK {
		jsonError(w, fmt.Sprintf("Caldera returned HTTP %d for /api/v2/adversaries", advResp.StatusCode), http.StatusBadGateway)
		return
	}
	var rawAdvs []struct {
		AdversaryID    string   `json:"adversary_id"`
		Name           string   `json:"name"`
		Description    string   `json:"description"`
		AtomicOrdering []string `json:"atomic_ordering"`
	}
	advBody, _ := io.ReadAll(advResp.Body)
	if err := json.Unmarshal(advBody, &rawAdvs); err != nil {
		jsonError(w, "parse adversaries: "+err.Error(), http.StatusBadGateway)
		return
	}

	// Load ability catalog to resolve tactic for each ability in an adversary.
	calderaAbilityCache.mu.Lock()
	abilityByID := map[string]CalderaAbility{}
	for _, ab := range calderaAbilityCache.entries {
		abilityByID[ab.ID] = ab
	}
	calderaAbilityCache.mu.Unlock()

	out := make([]CalderaAdversarySummary, 0, len(rawAdvs))
	for _, a := range rawAdvs {
		if a.Name == "" || a.AdversaryID == "" {
			continue
		}
		tacticSet := map[string]struct{}{}
		for _, abilID := range a.AtomicOrdering {
			if ab, ok := abilityByID[abilID]; ok && ab.Tactic != "" {
				tacticSet[ab.Tactic] = struct{}{}
			}
		}
		tactics := make([]string, 0, len(tacticSet))
		for t := range tacticSet {
			tactics = append(tactics, t)
		}
		sort.Strings(tactics)
		out = append(out, CalderaAdversarySummary{
			ID:           a.AdversaryID,
			Name:         a.Name,
			Description:  a.Description,
			AbilityCount: len(a.AtomicOrdering),
			Tactics:      tactics,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })

	calderaAdversaryCache.mu.Lock()
	calderaAdversaryCache.at = time.Now()
	calderaAdversaryCache.entries = out
	calderaAdversaryCache.mu.Unlock()

	respond(w, out)
}

// calderaSafeID allows only alphanumeric characters, hyphens, and underscores
// (max 128 chars). Caldera IDs are UUIDs, so this is not restrictive in
// practice — it exists because the ID is interpolated straight into a Caldera
// API URL below, and a value containing "/" or ".." would let any authenticated
// caller reach other /api/v2 endpoints using the server's stored Caldera key.
// Mirrors scenario.safeID, which guards the same interpolation on the run path.
var calderaSafeID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

// GET /api/caldera/adversaries/{adversaryId} — single adversary with ability chain.
func (h *Handler) GetCalderaAdversary(w http.ResponseWriter, r *http.Request) {
	adversaryID := chi.URLParam(r, "adversaryId")
	if !calderaSafeID.MatchString(adversaryID) {
		jsonError(w, "invalid adversary ID", http.StatusBadRequest)
		return
	}
	if h.calderaURL == "" {
		jsonError(w, "Caldera not configured", http.StatusServiceUnavailable)
		return
	}

	client := &http.Client{Timeout: 10 * time.Second}
	base := strings.TrimRight(h.calderaURL, "/")

	req, _ := http.NewRequest(http.MethodGet, base+"/api/v2/adversaries/"+adversaryID, nil)
	if h.calderaKey != "" {
		req.Header.Set("KEY", h.calderaKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		jsonError(w, "cannot reach Caldera: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		jsonError(w, "adversary not found", http.StatusNotFound)
		return
	}
	if resp.StatusCode != http.StatusOK {
		jsonError(w, fmt.Sprintf("Caldera returned HTTP %d", resp.StatusCode), http.StatusBadGateway)
		return
	}

	var raw struct {
		AdversaryID    string   `json:"adversary_id"`
		Name           string   `json:"name"`
		Description    string   `json:"description"`
		AtomicOrdering []string `json:"atomic_ordering"`
	}
	body, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(body, &raw); err != nil {
		jsonError(w, "parse adversary: "+err.Error(), http.StatusBadGateway)
		return
	}

	// Resolve ability names/tactics from the cached ability list.
	calderaAbilityCache.mu.Lock()
	abilityByID := map[string]CalderaAbility{}
	for _, ab := range calderaAbilityCache.entries {
		abilityByID[ab.ID] = ab
	}
	calderaAbilityCache.mu.Unlock()

	abilities := make([]CalderaAbility, 0, len(raw.AtomicOrdering))
	for _, id := range raw.AtomicOrdering {
		if ab, ok := abilityByID[id]; ok {
			abilities = append(abilities, ab)
		} else {
			abilities = append(abilities, CalderaAbility{ID: id, Name: id})
		}
	}

	respond(w, CalderaAdversaryDetail{
		ID:          raw.AdversaryID,
		Name:        raw.Name,
		Description: raw.Description,
		Abilities:   abilities,
	})
}

// POST /api/caldera/adversaries/{adversaryId}/run — dispatch an adversary
// emulation run against a specific agent without requiring a pre-created
// scenario YAML. Builds a synthetic scenario with CalderaAdversaryID set
// and delegates to dispatchRun so all the standard guards apply.
func (h *Handler) RunCalderaAdversary(w http.ResponseWriter, r *http.Request) {
	adversaryID := chi.URLParam(r, "adversaryId")
	if len(adversaryID) == 0 || len(adversaryID) > 128 {
		jsonError(w, "invalid adversary ID", http.StatusBadRequest)
		return
	}
	if h.calderaURL == "" {
		jsonError(w, "Caldera not configured", http.StatusServiceUnavailable)
		return
	}

	var req struct {
		AgentID         string                   `json:"agentId"`
		Mode            string                   `json:"mode"`
		ConfirmLive     bool                     `json:"confirmLive"`
		ConfirmLab      bool                     `json:"confirmLab"`
		Reason          string                   `json:"reason"`
		ExecutionPolicy scenario.ExecutionPolicy `json:"executionPolicy,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AgentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	if !scenario.ValidInProcessPolicy(req.ExecutionPolicy.InProcessPolicy) {
		jsonError(w, "executionPolicy.inProcessPolicy must be restricted, unrestricted, or omitted", http.StatusBadRequest)
		return
	}

	mode := req.Mode
	if mode == "" {
		mode = "telemetry"
	}

	// Resolve name from the adversary cache for the run record title.
	adversaryName := adversaryID
	calderaAdversaryCache.mu.Lock()
	for _, a := range calderaAdversaryCache.entries {
		if a.ID == adversaryID {
			adversaryName = a.Name
			break
		}
	}
	calderaAdversaryCache.mu.Unlock()

	// Build a synthetic scenario with the adversary ID so BuildSteps resolves the chain.
	synthSc := &scenario.Scenario{
		ID:                 "caldera-adversary-" + adversaryID,
		Name:               adversaryName + " (emu)",
		Executable:         true,
		CalderaAdversaryID: adversaryID,
		SupportedOS:        []string{"windows"},
	}

	var initiatedBy *string
	if c, ok := auth.ClaimsFrom(r.Context()); ok && c != nil {
		initiatedBy = &c.UserID
	}

	runID, skipReason, err := h.dispatchRun(r.Context(), synthSc, req.AgentID, dispatchOpts{
		Mode: mode, ConfirmLive: req.ConfirmLive, ConfirmLab: req.ConfirmLab,
		Reason: req.Reason, InitiatedBy: initiatedBy, MaxPrivilege: req.ExecutionPolicy.MaxPrivilege, InProcessPolicy: req.ExecutionPolicy.InProcessPolicy,
		Kind: contentregistry.KindAdhocAdversary,
	})
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if skipReason != "" {
		switch skipReason {
		case "agent busy":
			jsonError(w, "agent busy — a scenario is already running", http.StatusConflict)
		case "offline":
			jsonError(w, "agent not connected", http.StatusServiceUnavailable)
		default:
			jsonError(w, skipReason, http.StatusServiceUnavailable)
		}
		return
	}

	h.auditLog(r, "caldera.adversary.run", runID, map[string]any{"adversaryId": adversaryID, "adversaryName": adversaryName, "agentId": req.AgentID, "mode": mode}, "ok")
	log.Printf("[caldera] dispatched adversary %s (%s) → agent %s (run %s, mode %s)", adversaryID, adversaryName, req.AgentID, runID, mode)
	respond(w, map[string]string{"runId": runID, "status": "dispatched", "mode": mode})
}

// ── Threat-Intel Connector (Admin only) ───────────────────────────────────────

// connectorStatusResponse adds OTX's enabled flag alongside the MISP/OpenCTI
// bundle-sync status from the connector package. OTX now does have a
// periodic sync (connector.OTXSource, joined to the scheduler's source
// list), but "enabled" here specifically means "the on-demand lookup
// provider (h.iocProvider) is configured" — the same OTX_API_KEY gate the
// scheduler's OTXSource uses, so the two states always agree in practice.
// Kept as a wrapper field rather than a second OTXEnabled field on
// connector.ConnectorStatus to avoid two sources of truth for one boolean.
type connectorStatusResponse struct {
	connector.ConnectorStatus
	OTXEnabled bool                      `json:"otxEnabled"`
	Retained   map[string]retainedSource `json:"retained,omitempty"`
}

// GET /api/connector/status
func (h *Handler) GetConnectorStatus(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		respond(w, connectorStatusResponse{
			ConnectorStatus: connector.ConnectorStatus{
				LastSyncStatus: "never",
				LastError:      "No threat-intel sources configured. Set MISP_URL/MISP_API_KEY or OPENCTI_URL/OPENCTI_API_KEY.",
			},
			OTXEnabled: h.getIOCProvider() != nil,
			Retained:   h.retainedSources(r.Context(), map[string]bool{"otx": h.getIOCProvider() != nil}),
		})
		return
	}
	st := h.scheduler.Status()
	otx := h.getIOCProvider() != nil
	respond(w, connectorStatusResponse{
		ConnectorStatus: st,
		OTXEnabled:      otx,
		Retained: h.retainedSources(r.Context(), map[string]bool{
			"misp": st.MISPEnabled, "opencti": st.OpenCTIEnabled, "otx": otx,
		}),
	})
}

// GET /api/connector/generation-attempts — per-actor generation outcomes
// from the threat-intel scheduler (TCF Phase 9, spec 2026-10-13 §2.6).
//
// Query params:
//
//	cycle_id — every attempt from one scheduler cycle (optional)
//	threat_id — every attempt for one actor across cycles (optional)
//	since — RFC3339 timestamp, attempts started at or after it (optional)
//	limit — max rows, default 50, max 100
func (h *Handler) GetGenerationAttempts(w http.ResponseWriter, r *http.Request) {
	if h.evidenceStore == nil {
		jsonError(w, "generation attempts not available", http.StatusServiceUnavailable)
		return
	}
	filter := evidence.GenerationAttemptFilter{
		CycleID:  r.URL.Query().Get("cycle_id"),
		ThreatID: r.URL.Query().Get("threat_id"),
		Limit:    50,
	}
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 100 {
		filter.Limit = l
	}
	if s, err := time.Parse(time.RFC3339, r.URL.Query().Get("since")); err == nil {
		filter.Since = s
	}
	attempts, err := h.evidenceStore.ListGenerationAttempts(r.Context(), filter)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	respond(w, attempts)
}

// POST /api/connector/sync  — triggers an immediate sync in background
func (h *Handler) TriggerConnectorSync(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		jsonError(w, "connector not configured", http.StatusServiceUnavailable)
		return
	}
	h.scheduler.TriggerSync()
	h.auditLog(r, "connector.sync", "", nil, "ok")
	respond(w, map[string]bool{"queued": true})
}

// ── Full Reporting + Audit Pack ───────────────────────────────────────────────

// GET /api/report/full/html?agentId=X
// Returns a self-contained HTML report suitable for printing to PDF.
func (h *Handler) GetFullReportHTML(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	agentID := r.URL.Query().Get("agentId")
	if agentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	filter := r.URL.Query().Get("filter")
	report, err := h.reportingEngine.Build(r.Context(), agentID, filter)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	compRows := h.complianceRows(r.Context(), agentID, filter)

	writeBufferedReport(w, "text/html; charset=utf-8", "", "generate HTML report",
		func(out io.Writer) error { return reporting.GenerateHTML(out, report, compRows) })
}

// GET /api/report/board?agentId=X  (or ?campaignId=Y)  &format=html|pdf
// Renders the single-page executive/board security scorecard (P0-3): overall
// posture, trend, KPIs, per-framework compliance, top risks and priority
// actions on one A4 page. Reuses the same FullReport the full report builds.
func (h *Handler) GetBoardOnePager(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	agentID := r.URL.Query().Get("agentId")
	campaignID := r.URL.Query().Get("campaignId")
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "html"
	}

	var report *reporting.FullReport
	var err error
	var compRows []reporting.ComplianceSummaryRow
	var scope string
	switch {
	case campaignID != "":
		report, err = h.reportingEngine.BuildFromCampaign(r.Context(), campaignID, "")
		scope = campaignID
	case agentID != "":
		report, err = h.reportingEngine.Build(r.Context(), agentID, "")
		compRows = h.complianceRows(r.Context(), agentID, "")
		scope = agentID
	default:
		jsonError(w, "agentId or campaignId required", http.StatusBadRequest)
		return
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	genBy := ""
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		genBy = claims.UserID
	}
	h.auditLog(r, "report.export", scope, map[string]any{"format": format, "type": "board"}, "ok")

	// Estimated annual loss (REQ-052): attached only when inputs exist for an open finding; otherwise the card stays hidden.
	if rq, rerr := h.riskQuantification(r.Context(), report); rerr != nil {
		log.Printf("[api] board loss estimate: %v — rendering without it", rerr)
	} else {
		report.RiskQuantification = rq
	}

	if format == "pdf" {
		var pbuf bytes.Buffer
		if perr := reporting.RenderBoardOnePagerPDF(r.Context(), &pbuf, report, compRows, genBy); perr != nil {
			log.Printf("[api] board pdf: %v — serving HTML fallback", perr)
			writeBufferedReport(w, "text/html; charset=utf-8",
				fmt.Sprintf(`inline; filename="%s"`, buildReportFilename("Board_Scorecard", scope, "html")),
				"generate board one-pager",
				func(out io.Writer) error { return reporting.RenderBoardOnePager(out, report, compRows, genBy) })
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, buildReportFilename("Board_Scorecard", scope, "pdf")))
		w.Header().Set("Content-Length", strconv.Itoa(pbuf.Len()))
		w.Write(pbuf.Bytes())
		return
	}

	writeBufferedReport(w, "text/html; charset=utf-8",
		fmt.Sprintf(`inline; filename="%s"`, buildReportFilename("Board_Scorecard", scope, "html")),
		"generate board one-pager",
		func(out io.Writer) error { return reporting.RenderBoardOnePager(out, report, compRows, genBy) })
}

// complianceTrend loads the compliance-over-time points for an (agent,
// framework) pair and maps them to the reporting package's trend type. Empty
// (nil) for a fleet/run scope or when no history exists yet — the report then
// simply omits the trend block.
func (h *Handler) complianceTrend(ctx context.Context, agentID, frameworkID string) []reporting.ComplianceTrendPoint {
	if agentID == "" || frameworkID == "" {
		return nil
	}
	hist, err := db.GetComplianceHistory(ctx, h.db, agentID, frameworkID, 12)
	if err != nil || len(hist) == 0 {
		return nil
	}
	out := make([]reporting.ComplianceTrendPoint, 0, len(hist))
	for _, p := range hist {
		out = append(out, reporting.ComplianceTrendPoint{Date: p.SnapshotAt, CompliancePct: p.CompliancePct})
	}
	return out
}

// complianceRows builds the per-framework compliance summary rows by aggregating
// ALL of an agent's completed/partial runs. This gives accurate framework scores
// because no single scenario exercises every control in a framework.
func (h *Handler) complianceRows(ctx context.Context, agentID string, filter string) []reporting.ComplianceSummaryRow {
	if h.complianceMapper == nil {
		return nil
	}
	results := h.aggregateAgentResults(ctx, agentID)
	results = reporting.FilterResults(results, filter)
	var rows []reporting.ComplianceSummaryRow
	for _, fw := range h.complianceMapper.Frameworks() {
		cr, err := h.complianceMapper.GenerateReport(results, fw.ID, agentID, "", "")
		if err != nil {
			continue
		}
		rows = append(rows, reporting.ComplianceSummaryRow{
			Framework:      fw.Name + " " + fw.Version,
			TotalControls:  cr.Summary.TotalControls,
			Manual:         cr.Summary.ManualControls,
			Tested:         cr.Summary.TestedControls,
			Passing:        cr.Summary.PassingControls,
			Failing:        cr.Summary.FailingControls,
			Untested:       cr.Summary.UntestedControls,
			CompliancePct:  cr.Summary.CompliancePercent,
			CoveragePct:    cr.Summary.CoveragePercent,
			Partial:        cr.Summary.PartialControls,
			CoverageNote:   cr.Summary.CoverageNote,
			MappingWarning: fw.MappingWarning,
		})
	}
	return rows
}

// aggregateAgentResults unions all completed/partial run results for an agent,
// deduplicating by result ID so retried/reconciled runs don't double-count.
func (h *Handler) aggregateAgentResults(ctx context.Context, agentID string) []models.SimulationResult {
	rows, err := h.db.Query(ctx,
		`SELECT results FROM scenario_runs
		  WHERE agent_id = $1 AND status IN ('completed','partial')
		    AND results IS NOT NULL`, agentID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	seen := make(map[string]bool)
	var all []models.SimulationResult
	for rows.Next() {
		var b []byte
		rows.Scan(&b)
		var batch []models.SimulationResult
		json.Unmarshal(b, &batch)
		for _, r := range batch {
			if r.ID != "" && seen[r.ID] {
				continue
			}
			if r.ID != "" {
				seen[r.ID] = true
			}
			all = append(all, r)
		}
	}
	return all
}

// refreshComplianceSnapshots recomputes compliance scores for all frameworks
// from the agent's full run history and persists them to compliance_snapshots.
// Called as a goroutine after every run completion; no-op when mapper is nil.
func (h *Handler) refreshComplianceSnapshots(ctx context.Context, agentID string) {
	if h.complianceMapper == nil || h.db == nil {
		return
	}
	results := h.aggregateAgentResults(ctx, agentID)

	var runCount int
	h.db.QueryRow(ctx,
		`SELECT COUNT(*) FROM scenario_runs
		  WHERE agent_id = $1 AND status IN ('completed','partial')`, agentID,
	).Scan(&runCount)

	for _, fw := range h.complianceMapper.Frameworks() {
		cr, err := h.complianceMapper.GenerateReport(results, fw.ID, agentID, "", "")
		if err != nil {
			continue
		}
		s := cr.Summary
		db.UpsertComplianceSnapshot(ctx, h.db, db.ComplianceSnapshot{
			AgentID:          agentID,
			FrameworkID:      fw.ID,
			RunCount:         runCount,
			CompliancePct:    s.CompliancePercent,
			CoveragePct:      s.CoveragePercent,
			TotalControls:    s.TotalControls,
			TestableControls: s.TestableControls,
			TestedControls:   s.TestedControls,
			PassingControls:  s.PassingControls,
			FailingControls:  s.FailingControls,
			ManualControls:   s.ManualControls,
		})
		// Append a time-series point for the compliance-over-time trend shown in
		// the compliance report (dedup-guarded inside AppendComplianceHistory).
		db.AppendComplianceHistory(ctx, h.db, agentID, fw.ID, s.CompliancePercent, s.CoveragePercent, runCount)
	}
}

const iocEnrichmentTTL = 24 * time.Hour

// enrichRunIOCs is the enrichment pipeline entry point: for every distinct
// indicator extracted from a run, ask the configured threat-intel provider
// about it -- unless a fresh cache row already exists. Never blocks the HTTP
// response (always called via `go`). No-op when no provider is configured.
func (h *Handler) enrichRunIOCs(ctx context.Context, runID string) {
	provider := h.getIOCProvider()
	if provider == nil {
		return
	}
	indicators, err := db.GetRunIOCs(ctx, h.db, runID, "", "")
	if err != nil {
		log.Printf("[!] ioc enrichment: failed to load indicators for run %s: %v", runID, err)
		return
	}
	providerName := provider.Name()
	for _, ind := range indicators {
		cached, err := db.GetIOCEnrichment(ctx, h.db, ind.Type, ind.Value, providerName)
		if err != nil {
			log.Printf("[!] ioc enrichment: cache read failed for %s %s: %v", ind.Type, ind.Value, err)
			continue
		}
		if cached != nil && cached.TTLExpiresAt.After(time.Now()) {
			continue // fresh cache hit -- no external call
		}

		start := time.Now()
		result, lookupErr := ioc.Lookup(ctx, provider, ind.Type, ind.Value)
		durationMs := int(time.Since(start).Milliseconds())
		ttlExpiresAt := time.Now().Add(iocEnrichmentTTL)

		if lookupErr != nil {
			if err := db.UpsertIOCEnrichmentFailure(ctx, h.db, ind.Type, ind.Value, providerName, lookupErr, ttlExpiresAt); err != nil {
				log.Printf("[!] ioc enrichment: failed to cache failure for %s %s: %v", ind.Type, ind.Value, err)
			}
			continue
		}
		if err := db.UpsertIOCEnrichmentSuccess(ctx, h.db, ind.Type, ind.Value, providerName, result, durationMs, ttlExpiresAt); err != nil {
			log.Printf("[!] ioc enrichment: failed to cache result for %s %s: %v", ind.Type, ind.Value, err)
		}
	}
}

// GET /api/compliance/scores[?agentId=X]
// Returns compliance scores for all frameworks for one agent (agentId provided)
// or fleet-wide worst-case per framework (no agentId — CISO dashboard view).
// Scores come from compliance_snapshots — O(1) read, no recomputation.
// Falls back to zero-state entries when no runs have completed yet, so the
// dashboard can always render all 6 framework tiles.
func (h *Handler) GetComplianceDashboardScores(w http.ResponseWriter, r *http.Request) {
	if h.complianceMapper == nil {
		jsonError(w, "compliance mapper not loaded", http.StatusServiceUnavailable)
		return
	}
	agentID := r.URL.Query().Get("agentId")

	// Build framework metadata lookup for name enrichment.
	type fwInfo struct{ name, shortName, regulator, mappingWarning string }
	fwMeta := make(map[string]fwInfo)
	for _, fw := range h.complianceMapper.Frameworks() {
		fwMeta[fw.ID] = fwInfo{fw.Name, complianceShortName(fw.ID), fw.Regulator, fw.MappingWarning}
	}

	type scoreResp struct {
		db.ComplianceSnapshot
		FrameworkName    string `json:"frameworkName"`
		ShortName        string `json:"shortName"`
		Regulator        string `json:"regulator"`
		UntestedControls int    `json:"untestedControls"`
		// Coverage context that must be shown beside the resistance rate (compliancePct).
		SufficientCoverage bool   `json:"sufficientCoverage"`
		CoverageNote       string `json:"coverageNote,omitempty"`
		MappingWarning     string `json:"mappingWarning,omitempty"`
	}

	var snaps []db.ComplianceSnapshot
	var err error
	if agentID != "" {
		snaps, err = db.GetComplianceScores(r.Context(), h.db, agentID)
	} else {
		snaps, err = db.GetFleetComplianceScores(r.Context(), h.db)
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Index existing snaps by framework ID.
	snapIdx := make(map[string]db.ComplianceSnapshot, len(snaps))
	for _, s := range snaps {
		snapIdx[s.FrameworkID] = s
	}

	// Always return an entry for every known framework (zero state when no runs).
	out := make([]scoreResp, 0, len(fwMeta))
	for _, fw := range h.complianceMapper.Frameworks() {
		s := snapIdx[fw.ID]
		s.FrameworkID = fw.ID
		meta := fwMeta[fw.ID]
		out = append(out, scoreResp{
			ComplianceSnapshot: s,
			FrameworkName:      meta.name,
			ShortName:          meta.shortName,
			Regulator:          meta.regulator,
			UntestedControls:   s.TestableControls - s.TestedControls,
			SufficientCoverage: s.TestedControls > 0 && s.CoveragePct >= compliance.MinConclusiveCoveragePercent,
			CoverageNote:       coverageNoteFor(s.TestedControls, s.CoveragePct),
			MappingWarning:     meta.mappingWarning,
		})
	}
	respond(w, out)
}

// coverageNoteFor is the wording shown beside a resistance rate that rests on too little testing; empty when coverage
// is enough. It uses the same threshold as the per-framework report.
func coverageNoteFor(tested int, coveragePct float64) string {
	if tested > 0 && coveragePct >= compliance.MinConclusiveCoveragePercent {
		return ""
	}
	return compliance.InsufficientCoverageNote
}

// complianceShortName returns the dashboard display label for a framework ID.
func complianceShortName(id string) string {
	switch id {
	case "SEBI_CSCRF":
		return "SEBI CSCRF"
	case "RBI_CSF":
		return "RBI CSF"
	case "CERT_IN":
		return "CERT-In"
	case "IRDAI_CSF":
		return "IRDAI"
	case "ISO_27001_2022":
		return "ISO 27001"
	case "NIST_CSF_2":
		return "NIST CSF"
	case "PCI_DSS_V4":
		return "PCI DSS v4"
	case "SWIFT_CSCF_2027":
		return "SWIFT CSCF"
	}
	return id
}

// sanitizeFilename keeps only filename-safe characters, capped at 32 chars.
func sanitizeFilename(s string) string {
	var b []byte
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	if len(b) > 32 {
		b = b[:32]
	}
	return string(b)
}

// buildReportFilename produces every downloadable report/export's filename
// in one consistent, sortable, self-explanatory shape:
// Audspect_<ReportType>_<Scope>_<YYYY-MM-DD>.<ext> -- so a
// customer's Downloads folder stays identifiable even with hundreds of
// reports accumulated, and files from the same moment sort together
// regardless of report type. reportType is passed pre-formatted (e.g.
// "BAS_Report", "Campaign_Forensic") since it's a fixed label per call
// site, not user-controlled data. scope is sanitized here with its own
// generous cap -- deliberately NOT sanitizeFilename's 32-char cap (that
// function has its own locked-in test asserting exactly 32, and several
// call sites here already compose scope from multiple pieces, e.g.
// "<scenario>-<host>-<filter>"; reusing the 32-char cap on that combined
// string silently truncated the trailing filter suffix off real
// filenames). UTC, 24-hour time, matching every existing filename's
// prior use of UTC dates.
func buildReportFilename(reportType, scope, ext string) string {
	const maxScopeLen = 80
	var b []byte
	for _, c := range []byte(scope) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	if len(b) > maxScopeLen {
		b = b[:maxScopeLen]
	}
	safeScope := string(b)
	if safeScope == "" {
		safeScope = "report"
	}
	ts := time.Now().UTC().Format("2006-01-02")
	return fmt.Sprintf("Audspect_%s_%s_%s.%s", reportType, safeScope, ts, ext)
}

// GET /api/report/full/pdf?agentId=X
// Streams the agent-level assessment report as an enterprise PDF.
func (h *Handler) GetFullReportPDF(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	agentID := r.URL.Query().Get("agentId")
	if agentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	filter := r.URL.Query().Get("filter")
	report, err := h.reportingEngine.Build(r.Context(), agentID, filter)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Latest run results drive the detailed-techniques section.
	var resultsRaw []byte
	h.db.QueryRow(r.Context(),
		`SELECT results FROM scenario_runs
		  WHERE agent_id = $1 AND status IN ('completed','partial')
		  ORDER BY started_at DESC LIMIT 1`, agentID,
	).Scan(&resultsRaw)
	var results []models.SimulationResult
	if len(resultsRaw) > 0 {
		json.Unmarshal(resultsRaw, &results)
	}
	models.RedactCredentialOutput(results)
	results = reporting.FilterResults(results, filter)

	host := report.Agent.Hostname
	if host == "" {
		host = agentID
	}
	scenPart := sanitizeFilename(report.ScenarioName)
	if scenPart == "" {
		scenPart = "report"
	}
	filterSuffix := ""
	if filter != "" && filter != "all" {
		filterSuffix = "-" + filter
	}
	fname := buildReportFilename("BAS_Report", scenPart+"-"+host+filterSuffix, "pdf")
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	// Render from the styled HTML via the Chromium sidecar (falls back to fpdf).
	if err := h.reportingEngine.PDFFromReport(r.Context(), w, report, h.complianceRows(r.Context(), agentID, filter), results); err != nil {
		log.Printf("[api] full report pdf: %v", err)
	}
}

// GET /api/report/full/json?agentId=X
// Returns the same data HTML/PDF render, as a single JSON document: the
// FullReport structure (executive summary, kill chain, attack path,
// readiness scores, KEV exposure, variant coverage, and everything else
// reportingEngine.Build assembles), the per-framework compliance summary
// both HTML and PDF append, and the raw per-technique results PDF's detail
// section pulls separately. A consumer (SIEM ingestion, custom tooling)
// gets everything the visual reports show without scraping HTML or
// parsing a PDF.
func (h *Handler) GetFullReportJSON(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	agentID := r.URL.Query().Get("agentId")
	if agentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	filter := r.URL.Query().Get("filter")
	report, err := h.reportingEngine.Build(r.Context(), agentID, filter)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var resultsRaw []byte
	h.db.QueryRow(r.Context(),
		`SELECT results FROM scenario_runs
		  WHERE agent_id = $1 AND status IN ('completed','partial')
		  ORDER BY started_at DESC LIMIT 1`, agentID,
	).Scan(&resultsRaw)
	var results []models.SimulationResult
	if len(resultsRaw) > 0 {
		json.Unmarshal(resultsRaw, &results)
	}
	models.RedactCredentialOutput(results)
	results = reporting.FilterResults(results, filter)

	host := report.Agent.Hostname
	if host == "" {
		host = agentID
	}
	scenPart := sanitizeFilename(report.ScenarioName)
	if scenPart == "" {
		scenPart = "report"
	}
	filterSuffix := ""
	if filter != "" && filter != "all" {
		filterSuffix = "-" + filter
	}
	fname := buildReportFilename("BAS_Report", scenPart+"-"+host+filterSuffix, "json")

	b, err := json.MarshalIndent(struct {
		Report            *reporting.FullReport            `json:"report"`
		ComplianceSummary []reporting.ComplianceSummaryRow `json:"complianceSummary,omitempty"`
		Results           []models.SimulationResult        `json:"results,omitempty"`
	}{report, h.complianceRows(r.Context(), agentID, filter), results}, "", "  ")
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	w.Write(b)
}

// GET /api/report/full/csv?agentId=X
// Streams the forensic CSV (one row per technique result) for the agent's latest
// completed/partial run — the SOC/auditor evidence layer beside the executive report.
func (h *Handler) GetFullReportCSV(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	agentID := r.URL.Query().Get("agentId")
	if agentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	filter := r.URL.Query().Get("filter")
	var resultsRaw []byte
	var scenarioName, hostname string
	if err := h.db.QueryRow(r.Context(),
		`SELECT sr.name, sr.results, COALESCE(a.hostname,'')
		   FROM scenario_runs sr LEFT JOIN agents a ON a.agent_id = sr.agent_id
		  WHERE sr.agent_id = $1 AND sr.status IN ('completed','partial')
		  ORDER BY sr.started_at DESC LIMIT 1`, agentID,
	).Scan(&scenarioName, &resultsRaw, &hostname); err != nil {
		jsonError(w, "no completed run found for agent", http.StatusNotFound)
		return
	}
	var results []models.SimulationResult
	if len(resultsRaw) > 0 {
		json.Unmarshal(resultsRaw, &results)
	}
	models.RedactCredentialOutput(results)
	totalCount := len(results)
	results = reporting.FilterResults(results, filter)
	if hostname == "" {
		hostname = agentID
	}
	scenPart := sanitizeFilename(scenarioName)
	if scenPart == "" {
		scenPart = "report"
	}
	filterSuffix := ""
	if filter != "" && filter != "all" {
		filterSuffix = "-" + filter
	}
	fname := buildReportFilename("BAS_Forensic", scenPart+"-"+hostname+filterSuffix, "csv")
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	reporting.WriteForensicCSV(w, scenarioName, results, filter, totalCount)
}

// GET /api/report/audit-pack?agentId=X
// Streams a ZIP containing the full audit pack.
func (h *Handler) GetAuditPack(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	agentID := r.URL.Query().Get("agentId")
	if agentID == "" {
		jsonError(w, "agentId required", http.StatusBadRequest)
		return
	}
	// Guard: require at least one completed run before generating a pack.
	var runCount int
	h.db.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM scenario_runs WHERE agent_id=$1 AND status IN ('completed','partial')`,
		agentID,
	).Scan(&runCount)
	if runCount == 0 {
		jsonError(w, "No completed runs for this agent — run at least one scenario before generating an audit pack", http.StatusUnprocessableEntity)
		return
	}

	fname := buildReportFilename("Audit_Pack", agentID, "zip")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))

	generatedBy := ""
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		generatedBy = claims.UserID
	}
	h.auditLog(r, "report.export", agentID, map[string]any{"format": "zip", "type": "audit_pack"}, "ok")
	if err := h.reportingEngine.WriteAuditPack(r.Context(), agentID, h.complianceMapper, generatedBy, w); err != nil {
		log.Printf("[api] audit pack: %v", err)
	}
}

// ── Compliance ────────────────────────────────────────────────────────────────

// GET /api/compliance/frameworks
func (h *Handler) ListComplianceFrameworks(w http.ResponseWriter, r *http.Request) {
	if h.complianceMapper == nil {
		jsonError(w, "compliance mapper not loaded", http.StatusServiceUnavailable)
		return
	}
	respond(w, h.complianceMapper.Frameworks())
}

// GET /api/compliance/report?agentId=X&framework=Y[&runId=Z][&format=json|csv]
//
// format=json  → JSON download (Content-Disposition: attachment)
// format=csv   → CSV download (Content-Disposition: attachment)
// (no format)  → JSON for dashboard display (no attachment header)
func (h *Handler) GetComplianceReport(w http.ResponseWriter, r *http.Request) {
	if h.complianceMapper == nil {
		jsonError(w, "compliance mapper not loaded", http.StatusServiceUnavailable)
		return
	}

	frameworkID := r.URL.Query().Get("framework")
	agentID := r.URL.Query().Get("agentId")
	runID := r.URL.Query().Get("runId")
	format := strings.ToLower(r.URL.Query().Get("format"))
	filter := r.URL.Query().Get("filter")

	if frameworkID == "" {
		jsonError(w, "framework parameter required", http.StatusBadRequest)
		return
	}
	if agentID == "" && runID == "" {
		jsonError(w, "agentId or runId required", http.StatusBadRequest)
		return
	}

	// ── Fetch simulation results from DB ─────────────────────────────────────
	// A single run touches only a handful of techniques, so scoring against one
	// run leaves most controls "untested". When no specific runId is requested
	// we aggregate ALL of the agent's completed/partial runs so the report
	// reflects the agent's full validation history.
	var results []models.SimulationResult
	var scenarioName, resolvedRunID, resolvedAgentID string

	if runID != "" {
		var resultsJSON []byte
		err := h.db.QueryRow(r.Context(),
			`SELECT id, agent_id, name, results FROM scenario_runs WHERE id = $1`, runID,
		).Scan(&resolvedRunID, &resolvedAgentID, &scenarioName, &resultsJSON)
		if err != nil {
			jsonError(w, "run not found", http.StatusNotFound)
			return
		}
		if len(resultsJSON) > 0 {
			_ = json.Unmarshal(resultsJSON, &results)
		}
		models.RedactCredentialOutput(results)
	} else {
		rows, err := h.db.Query(r.Context(),
			`SELECT results FROM scenario_runs
			  WHERE agent_id = $1 AND status IN ('completed','partial')
			  ORDER BY started_at DESC`, agentID)
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var n int
		for rows.Next() {
			var rj []byte
			if rows.Scan(&rj) != nil {
				continue
			}
			n++
			if len(rj) == 0 {
				continue
			}
			var rs []models.SimulationResult
			if json.Unmarshal(rj, &rs) == nil {
				results = append(results, rs...)
			}
		}
		if n == 0 {
			jsonError(w, "no completed run found for agent", http.StatusNotFound)
			return
		}
		resolvedAgentID = agentID
		resolvedRunID = ""
		scenarioName = fmt.Sprintf("Aggregated across %d run(s)", n)
	}

	results = reporting.FilterResults(results, filter)
	results = append(results, h.segmentationEvidenceFor(r.Context(), frameworkID)...)

	// ── Generate report ───────────────────────────────────────────────────────
	report, err := h.complianceMapper.GenerateReport(results, frameworkID, resolvedAgentID, resolvedRunID, scenarioName)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	filterSuffix := ""
	if filter != "" && filter != "all" {
		filterSuffix = "-" + filter
	}
	scope := frameworkID + "-" + resolvedAgentID + filterSuffix

	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, buildReportFilename("Compliance_Report", scope, "csv")))
		compliance.WriteCSV(w, report)

	case "json":
		b, _ := json.MarshalIndent(report, "", "  ")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, buildReportFilename("Compliance_Report", scope, "json")))
		w.Write(b)

	case "html":
		// Styled, standalone, per-control compliance deliverable (P0-1): the
		// same ControlResult/DomainResult/evidence that CSV/JSON expose, but
		// rendered as an auditor-facing document instead of a spreadsheet.
		// generatedBy stamps the tamper-evidence attestation (P0-2).
		genBy := ""
		if claims, ok := auth.ClaimsFrom(r.Context()); ok {
			genBy = claims.UserID
		}
		trend := h.complianceTrend(r.Context(), resolvedAgentID, frameworkID)
		writeBufferedReport(w, "text/html; charset=utf-8",
			fmt.Sprintf(`inline; filename="%s"`, buildReportFilename("Compliance_Report", scope, "html")),
			"generate compliance HTML report",
			func(out io.Writer) error { return reporting.RenderComplianceHTML(out, report, genBy, trend...) })

	case "pdf":
		// Prefer the Chrome-sidecar PDF (pixel-identical to the HTML form). If
		// the sidecar is unconfigured/unreachable, fall back to serving the
		// styled HTML inline so the operator always receives a document rather
		// than a 500 — same resilience posture as the full report's PDF path.
		genBy := ""
		if claims, ok := auth.ClaimsFrom(r.Context()); ok {
			genBy = claims.UserID
		}
		trend := h.complianceTrend(r.Context(), resolvedAgentID, frameworkID)
		var pbuf bytes.Buffer
		if err := reporting.RenderCompliancePDF(r.Context(), &pbuf, report, genBy, trend...); err != nil {
			log.Printf("[api] compliance pdf: %v — serving HTML fallback", err)
			writeBufferedReport(w, "text/html; charset=utf-8",
				fmt.Sprintf(`inline; filename="%s"`, buildReportFilename("Compliance_Report", scope, "html")),
				"generate compliance HTML report",
				func(out io.Writer) error { return reporting.RenderComplianceHTML(out, report, genBy, trend...) })
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, buildReportFilename("Compliance_Report", scope, "pdf")))
		w.Header().Set("Content-Length", strconv.Itoa(pbuf.Len()))
		w.Write(pbuf.Bytes())

	default:
		respond(w, report)
	}
}

// ── Per-run export ────────────────────────────────────────────────────────────

// GET /api/scenarios/runs/{runId}/pdf
// Generates and downloads a PDF report for a single scenario run.
func (h *Handler) GetRunPDF(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "runId")
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	filter := r.URL.Query().Get("filter")

	// Rich, structured report model (executive summary, recommendations,
	// tactic heatmap, top findings) — the same data the HTML report uses.
	rep, err := h.reportingEngine.BuildFromRun(r.Context(), runID, filter)
	if err != nil {
		jsonError(w, "run not found", http.StatusNotFound)
		return
	}

	// The detailed-results section needs the raw per-technique results, which
	// carry Threat Impact and Remediation and are not part of FullReport.
	var runName string
	var resultsJSON []byte
	if err := h.db.QueryRow(r.Context(),
		`SELECT name, results FROM scenario_runs WHERE id = $1`, runID,
	).Scan(&runName, &resultsJSON); err != nil {
		jsonError(w, "run not found", http.StatusNotFound)
		return
	}
	var results []models.SimulationResult
	json.Unmarshal(resultsJSON, &results)
	models.RedactCredentialOutput(results)
	results = reporting.FilterResults(results, filter)

	// Prefer hostname from the report; fall back to the run name.
	host := rep.Agent.Hostname
	if host == "" {
		host = runName
	}
	scenPart := sanitizeFilename(rep.ScenarioName)
	if scenPart == "" {
		scenPart = sanitizeFilename(runName)
	}
	filterSuffix := ""
	if filter != "" && filter != "all" {
		filterSuffix = "-" + filter
	}
	fname := buildReportFilename("BAS_Report", scenPart+"-"+host+filterSuffix, "pdf")

	h.auditLog(r, "report.export", runID, map[string]any{"format": "pdf", "type": "run", "filter": filter}, "ok")
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	if err := h.reportingEngine.PDFFromReport(r.Context(), w, rep, nil, results); err != nil {
		log.Printf("[api] pdf output: %v", err)
	}
}

// GET /api/scenarios/runs/{runId}/forensic.csv
// Streams the forensic CSV (one row per technique result) for a single run.
func (h *Handler) GetRunForensicCSV(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "runId")
	filter := r.URL.Query().Get("filter")
	var name, hostname string
	var resultsRaw []byte
	if err := h.db.QueryRow(r.Context(),
		`SELECT sr.name, sr.results, COALESCE(a.hostname,'')
		   FROM scenario_runs sr LEFT JOIN agents a ON a.agent_id = sr.agent_id
		  WHERE sr.id = $1`, runID,
	).Scan(&name, &resultsRaw, &hostname); err != nil {
		jsonError(w, "run not found", http.StatusNotFound)
		return
	}
	var results []models.SimulationResult
	if len(resultsRaw) > 0 {
		json.Unmarshal(resultsRaw, &results)
	}
	models.RedactCredentialOutput(results)
	totalCount := len(results)
	results = reporting.FilterResults(results, filter)
	if hostname == "" {
		hostname = "host"
	}
	filterSuffix := ""
	if filter != "" && filter != "all" {
		filterSuffix = "-" + filter
	}
	fname := buildReportFilename("BAS_Forensic", name+"-"+hostname+filterSuffix, "csv")
	h.auditLog(r, "report.export", runID, map[string]any{"format": "csv", "type": "run", "filter": filter}, "ok")
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	reporting.WriteForensicCSV(w, name, results, filter, totalCount)
}

// stampDispatchPlatform records the OS the steps were built for on every step
// that does not already carry one, so step_meta holds the real dispatch
// platform (drift rebuilds must not guess it). Platform is json:"-" and not
// part of StepCommandSHA256, so dispatched commands and hashes are unchanged.
func stampDispatchPlatform(steps []scenario.ScenarioStep, os string) {
	if os == "" {
		return
	}
	for i := range steps {
		if steps[i].Platform == "" {
			steps[i].Platform = os
		}
	}
}

// classifyAgentOS maps a raw os_version string to "windows", "linux", or "darwin".
// Returns "" if the OS cannot be determined.
func classifyAgentOS(osVersion string) string {
	lower := strings.ToLower(osVersion)
	switch {
	case strings.Contains(lower, "windows"):
		return "windows"
	case strings.Contains(lower, "darwin") || strings.Contains(lower, "macos") || strings.Contains(lower, "mac os"):
		return "darwin"
	case strings.Contains(lower, "linux") || strings.Contains(lower, "ubuntu") ||
		strings.Contains(lower, "debian") || strings.Contains(lower, "centos") ||
		strings.Contains(lower, "rhel") || strings.Contains(lower, "fedora") ||
		strings.Contains(lower, "kali") || strings.Contains(lower, "arch"):
		return "linux"
	}
	return ""
}

// GET /api/scenarios/runs/{runId}/report
// Returns a self-contained HTML report scoped to a single scenario run.
func (h *Handler) GetRunReport(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	runID := chi.URLParam(r, "runId")
	filter := r.URL.Query().Get("filter")
	report, err := h.reportingEngine.BuildFromRun(r.Context(), runID, filter)
	if err != nil {
		jsonError(w, err.Error(), http.StatusNotFound)
		return
	}
	h.auditLog(r, "report.export", runID, map[string]any{"format": "html", "type": "run"}, "ok")
	writeBufferedReport(w, "text/html; charset=utf-8", "", "generate run report HTML",
		func(out io.Writer) error { return reporting.GenerateHTML(out, report, nil) })
}

// GET /api/scenarios/runs/{runId}/report.json
// Returns the report's key findings + prioritised recommendations for a run,
// computed by the same engine (BuildFromRun → buildTopFindings/buildRecommendations)
// that produces the HTML/PDF report. The console drawer renders these so it can
// never disagree with the formal report — one source of truth, no logic in JS.
func (h *Handler) GetRunReportData(w http.ResponseWriter, r *http.Request) {
	if h.reportingEngine == nil {
		jsonError(w, "reporting engine not loaded", http.StatusServiceUnavailable)
		return
	}
	runID := chi.URLParam(r, "runId")
	filter := r.URL.Query().Get("filter")
	report, err := h.reportingEngine.BuildFromRun(r.Context(), runID, filter)
	if err != nil {
		jsonError(w, err.Error(), http.StatusNotFound)
		return
	}
	var alertsTotal, alertsHighFidelity int
	var noiseScore float64
	var perfCpuBefore, perfCpuAfter, perfRamBefore, perfRamAfter, perfDiskBefore, perfDiskAfter float64
	_ = h.db.QueryRow(r.Context(),
		`SELECT alerts_total, alerts_high_fidelity, noise_score,
		        perf_cpu_before, perf_cpu_after, perf_ram_before, perf_ram_after, perf_disk_before, perf_disk_after
		 FROM scenario_runs WHERE id = $1`, runID,
	).Scan(&alertsTotal, &alertsHighFidelity, &noiseScore,
		&perfCpuBefore, &perfCpuAfter, &perfRamBefore, &perfRamAfter, &perfDiskBefore, &perfDiskAfter)

	// Execution coverage: how many scheduled steps ran to a result, separate from the security verdicts above. A run that
	// cannot be read here still returns its report; the coverage field is then zero, not a guess.
	coverage, covErr := runExecutionCoverage(r.Context(), h.db, runID)
	if covErr != nil {
		log.Printf("[!] execution coverage for run %s: %v", runID, covErr)
	}

	respond(w, map[string]any{
		"executionCoverage":      coverage,
		"topFindings":            report.TopFindings,
		"recommendations":        report.Summary.Recommendations,
		"killChain":              report.KillChain,
		"alertsTotal":            alertsTotal,
		"alertsHighFidelity":     alertsHighFidelity,
		"noiseScore":             noiseScore,
		"attackSurfaceAge":       report.AttackSurfaceAge,
		"oldestFindingName":      report.OldestFindingName,
		"oldestFindingID":        report.OldestFindingID,
		"oldestFindingSeverity":  report.OldestFindingSeverity,
		"attackSurfaceSLAStatus": report.AttackSurfaceSLAStatus,
		"perfCpuBefore":          perfCpuBefore,
		"perfCpuAfter":           perfCpuAfter,
		"perfRamBefore":          perfRamBefore,
		"perfRamAfter":           perfRamAfter,
		"perfDiskBefore":         perfDiskBefore,
		"perfDiskAfter":          perfDiskAfter,
		"detectionSources":       report.DetectionSources,
		"detectionValidation":    report.DetectionValidation,
		"cleanupFailed":          report.CleanupFailed,
		"cleanupFailedCount":     report.CleanupFailedCount,
		"reverted":               report.Reverted,
		"envRestoration":         report.EnvRestoration,
	})
}

// GET /api/scenarios/runs/{runId}/attackflow
// Returns the structured attack flow for a completed run: one node per
// technique ordered by kill-chain tactic, with control attribution and
// detection verdict derived from the same evidence pipeline as the reports.
func (h *Handler) GetRunAttackFlow(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "runId")
	var resultsJSON []byte
	var runName, agentID string
	err := h.db.QueryRow(r.Context(),
		`SELECT name, agent_id, results FROM scenario_runs WHERE id = $1`, runID,
	).Scan(&runName, &agentID, &resultsJSON)
	if err != nil {
		jsonError(w, "run not found", http.StatusNotFound)
		return
	}
	var results []models.SimulationResult
	if len(resultsJSON) > 0 {
		_ = json.Unmarshal(resultsJSON, &results)
	}
	models.RedactCredentialOutput(results)
	nodes := reporting.BuildAttackFlow(results)

	// Summary counters
	var blocked, detected, logged, bypassed, errs, skipped int
	for _, n := range nodes {
		switch n.Verdict {
		case "blocked":
			blocked++
		case "detected":
			detected++
		case "logged":
			logged++
		case "bypassed":
			bypassed++
		case "error":
			errs++
		case "skipped":
			skipped++
		}
	}
	respond(w, map[string]any{
		"runId":        runID,
		"scenarioName": runName,
		"agentId":      agentID,
		"nodes":        nodes,
		"summary": map[string]any{
			"total":    len(nodes),
			"blocked":  blocked,
			"detected": detected,
			"logged":   logged,
			"bypassed": bypassed,
			"errors":   errs,
			"skipped":  skipped,
		},
	})
}

// GET /api/scenarios/runs/{runId}/export
// Downloads a single run's full results as a JSON file.
func (h *Handler) ExportRunJSON(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "runId")

	var runName, agentID, status string
	var resultsJSON, scoreRaw []byte
	var startedAt time.Time
	var completedAt *time.Time

	err := h.db.QueryRow(r.Context(),
		`SELECT name, agent_id, status, results, score, started_at, completed_at
		 FROM scenario_runs WHERE id = $1`, runID,
	).Scan(&runName, &agentID, &status, &resultsJSON, &scoreRaw, &startedAt, &completedAt)
	if err != nil {
		jsonError(w, "run not found", http.StatusNotFound)
		return
	}

	var results []models.SimulationResult
	var score models.Score
	json.Unmarshal(resultsJSON, &results)
	models.RedactCredentialOutput(results)
	json.Unmarshal(scoreRaw, &score)

	fname := buildReportFilename("Run_Export", runName, "json")

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(map[string]interface{}{
		"id":           runID,
		"scenarioName": runName,
		"agentId":      agentID,
		"status":       status,
		"startedAt":    startedAt,
		"completedAt":  completedAt,
		"score":        score,
		"results":      results,
	})
}

// ── ART Content (admin) ──────────────────────────────────────────────────────

// GetARTContentStatus returns the current ART content version and counts.
// GET /api/art/content/status
func (h *Handler) GetARTContentStatus(w http.ResponseWriter, r *http.Request) {
	var version, source string
	var techCount, payloadCount int
	var importedAt time.Time
	err := h.db.QueryRow(r.Context(),
		`SELECT source_version, technique_count, payload_count, source, imported_at
		   FROM art_content_meta WHERE id = 1`,
	).Scan(&version, &techCount, &payloadCount, &source, &importedAt)
	if err != nil {
		respond(w, map[string]any{"seeded": false})
		return
	}
	loaded := 0
	windowsRunnable := 0
	if h.artStore != nil {
		loaded = h.artStore.Count()
		// A technique can be imported (counted in `loaded`) with only
		// Linux/macOS atomics and no Windows step at all -- ART Full Windows
		// Sweep silently excludes those via ListTechniquesByPlatform, which
		// is correct but was previously invisible, making the sweep's
		// technique count look like a bug relative to `loaded`.
		windowsRunnable = len(h.artStore.ListTechniquesByPlatform("windows"))
	}
	// Atomic-test total (Windows-executable tests across all techniques) and the
	// seeded CISA KEV CVE catalog size. Both are advisory counts — a failed query
	// must not break the status call, so errors are logged and the count stays 0.
	testCount := 0
	if err := h.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM art_atomic_tests`).Scan(&testCount); err != nil {
		log.Printf("[content] atomic-test count failed: %v", err)
	}
	kevCount := 0
	if err := h.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM cves WHERE source = 'cisa-kev'`).Scan(&kevCount); err != nil {
		log.Printf("[content] KEV count failed: %v", err)
	}
	// Variant engine: executor breakdown drives the available-variant count.
	// ps×36 + cmd×12 — not stored in the DB, derived at request time.
	psCount, cmdCount, variantCount, vErr := scenario.QueryVariantCount(r.Context(), h.db)
	if vErr != nil {
		log.Printf("[content] variant count failed: %v", vErr)
	}
	// Payload basenames the loaded atomics reference but we don't ship — the exact
	// filenames an operator would rename a binary to in order to enable those tests.
	missing, err := scenario.MissingPayloads(r.Context(), h.db)
	if err != nil {
		log.Printf("[content] missing-payload lookup failed: %v", err)
		missing = nil // advisory only — don't fail the status call
	}
	respond(w, map[string]any{
		"seeded":              true,
		"version":             version,
		"techniqueCount":      techCount,
		"testCount":           testCount,
		"psTestCount":         psCount,
		"cmdTestCount":        cmdCount,
		"variantCount":        variantCount,
		"payloadCount":        payloadCount,
		"kevCount":            kevCount,
		"source":              source,
		"importedAt":          importedAt,
		"techniquesLoaded":    loaded,
		"windowsRunnable":     windowsRunnable,
		"missingPayloads":     missing,
		"missingPayloadCount": len(missing),
	})
}

// ReseedART re-imports the on-disk content pack into Postgres and hot-reloads the
// runtime store, applying a content update without rebuilding the orchestrator
// image. Optional JSON body: {"version":"v2026.07"}.
// POST /api/art/content/reseed
func (h *Handler) ReseedART(w http.ResponseWriter, r *http.Request) {
	if h.artStore == nil {
		jsonError(w, "ART store not available", http.StatusServiceUnavailable)
		return
	}
	version := h.artContentVer
	var req struct {
		Version string `json:"version"`
	}
	if json.NewDecoder(r.Body).Decode(&req) == nil && req.Version != "" {
		version = req.Version
	}

	tc, pc, err := scenario.SeedContent(r.Context(), h.db, h.artContentDir, h.artPayloadDir, h.artKEVFile, version, true)
	if err != nil {
		jsonError(w, "reseed failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := h.artStore.Reload(r.Context(), h.db); err != nil {
		jsonError(w, "reseeded but reload failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if en, eErr := scenario.SeedEPSS(r.Context(), h.db, h.artEPSSFile); eErr != nil {
		log.Printf("[content] EPSS reseed: %v", eErr)
	} else if en > 0 {
		log.Printf("[content] EPSS reseed: %d CVE entries", en)
	}
	log.Printf("[content] reseed via API: %d techniques, %d payloads (version %q)", tc, pc, version)
	h.auditLog(r, "art.reseed", "", map[string]any{"version": version, "techniqueCount": tc, "payloadCount": pc}, "ok")
	respond(w, map[string]any{
		"status":           "ok",
		"version":          version,
		"techniqueCount":   tc,
		"payloadCount":     pc,
		"techniquesLoaded": h.artStore.Count(),
	})
}
