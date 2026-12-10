package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/audspect/bas/internal/aisink"
	"github.com/audspect/bas/internal/auth"
	"github.com/audspect/bas/internal/cloudsink"
	exercisetracker "github.com/audspect/bas/internal/exercise/tracker"
	"github.com/audspect/bas/internal/license"
	"github.com/audspect/bas/internal/telnetsink"
	"github.com/audspect/bas/internal/wafmodsec"
	"github.com/audspect/bas/internal/webhooksink"
	"github.com/audspect/bas/internal/ws"
)

// healthHandler is the liveness probe shared by Mount and MountEnrollment.
func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"ok"}`))
}

// MountEnrollment builds the deliberately minimal router for the :9444
// enrollment listener (spec Section 1): that listener requires no client
// certificate, so it must expose only initial CSR bootstrap and a liveness
// probe -- never the full API surface Mount serves (the dashboard, the
// /ws/agent legacy-secret fallback, and so on). Every other path is a 404.
// The same middleware stack as Mount applies, so requests here are logged,
// counted, panic-recovered and license-gated identically.
func MountEnrollment(h *Handler) http.Handler {
	r := chi.NewRouter()
	r.Use(trustedRealIP)
	r.Use(h.RequestLoggingMiddleware)
	r.Use(middleware.Recoverer)
	r.Use(middleware.StripSlashes)
	r.Use(LicenseGate)
	r.Post("/api/agents/enroll-csr", h.EnrollCSR)
	r.Post("/api/agents/recover-csr", h.RecoverCSR)
	r.Get("/health", healthHandler)
	return r
}

// Mount builds the full HTTP router and returns it.
// staticHandler serves the dashboard SPA — pass StaticHandler(cfg.CSPMode) in production
// (embedded FS) or http.FileServer(http.Dir("./wwwroot")) in tests/dev.
// rateLimitPerMin <= 0 disables rate limiting entirely (the default —
// existing installs are never surprise-limited on upgrade).
func Mount(h *Handler, hub *ws.Hub, jwtSecret, agentSecret string, staticHandler http.Handler, rateLimitPerMin, rateLimitBurst int, tracker ...*exercisetracker.Tracker) http.Handler {
	r := chi.NewRouter()

	// trustedRealIP (realip.go) replaces chi's own middleware.RealIP, which
	// unconditionally trusts X-Forwarded-For/X-Real-IP -- spoofable by any
	// direct client in this product's default (no bundled reverse proxy)
	// deployment. See that file's doc comment for the full rationale.
	r.Use(trustedRealIP)
	r.Use(h.RequestLoggingMiddleware)
	r.Use(middleware.Recoverer)
	r.Use(middleware.StripSlashes)
	r.Use(LicenseGate)
	r.Use(ProductGate(license.PermitsNow))

	// API rate limiting (opt-in) — a single global token-bucket limit shared
	// by the SCIM and JWT-authenticated groups below, protecting against a
	// runaway client on this single-tenant-per-database product. Not a
	// per-tenant commercial quota system (that's Audspect Cloud's concern).
	var rateLimit func(http.Handler) http.Handler
	if rateLimitPerMin > 0 {
		rateLimit = RateLimitMiddleware(rateLimitPerMin, rateLimitBurst)
	}

	// ── Public endpoints (no auth) ────────────────────────────────────────
	r.Get("/api/license/status", h.GetLicenseStatus)
	r.Post("/api/auth/login", h.Login)
	r.Post("/api/auth/logout", h.Logout)
	r.Post("/api/auth/recover", h.RecoverPassword) // forgotten administrator password: needs the setup.conf recovery passphrase
	r.Post("/api/auth/setup", h.Setup)             // first-run admin provisioning (installer)
	r.Get("/login/{tenantSlug}/sso", h.InitiateSSOLogin)
	r.Get("/api/auth/sso/callback", h.SSOCallback)
	r.Get("/api/config/ca-root", h.GetCARoot)
	r.Get("/api/agent/install-script", h.GetAgentInstallScript)
	r.Post("/api/csp-report", h.CSPReport) // CSP violation reports; browsers send them without credentials (G1d)

	// Generic inbound security-event ingestion -- authenticated by its own
	// shared secret (see validateIngestAuth), not the JWT session auth
	// this group's name implies; placed here because it is, like the CSP
	// report endpoint above, called by something other than a logged-in
	// browser session. IngestEvents itself 404s when unconfigured. Rate
	// limited like the JWT/SCIM groups below: an externally-reachable
	// write endpoint is exactly the runaway-client case that guard exists
	// for.
	if rateLimit != nil {
		r.With(rateLimit).Post("/api/ingest/v1/events", h.IngestEvents)
	} else {
		r.Post("/api/ingest/v1/events", h.IngestEvents)
	}

	// Agent endpoints — protected by optional AGENT_SECRET shared token.
	// When agentSecret is empty these remain open (backward compat).
	r.Get("/api/agents/ping", h.PingAgent)
	r.Post("/api/agents/enroll", h.EnrollAgent)
	r.Post("/api/agents/enroll-csr", h.EnrollCSR)
	r.Post("/api/agents/unenroll", h.UnenrollAgent)
	r.Post("/api/agents/{agentId}/uninstall-result", h.UninstallAgentResult)
	r.Post("/api/agents/events", h.ReceiveEvents)
	r.Post("/api/heartbeat", h.Heartbeat)
	r.Post("/api/scenarios/result", h.SubmitScenarioResult)
	r.Post("/api/scenarios/events", h.SubmitRunEvents)
	r.Post("/api/scenarios/runs/{runId}/detections", h.SubmitRunDetections)
	r.Post("/api/scenarios/runs/{runId}/host-events", h.SubmitRunHostEvents)
	r.Post("/api/attackpath/collect", h.SubmitAttackPathCollection)
	r.Post("/api/attackpath/sharphound", h.SubmitAttackPathSharpHound)
	r.Post("/api/attackpath/jobs/{id}/ack", h.AckAttackPathJob)

	// WebSocket — agents connect here. See wsAgentAuthorized (mtls_context.go)
	// for the identity-check logic this delegates to.
	r.Get("/ws/agent", func(w http.ResponseWriter, req *http.Request) {
		if license.Current().State.Blocked() {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if ok, code, msg := wsAgentAuthorized(req, agentSecret); !ok {
			http.Error(w, msg, code)
			return
		}
		hub.ServeAgentWS(w, req)
	})

	// WebSocket — browser dashboard.
	// Requires a valid JWT from the bas_token cookie or Authorization header.
	r.Get("/ws/browser", func(w http.ResponseWriter, req *http.Request) {
		if license.Current().State.Blocked() {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		tokenStr := auth.TokenFromRequest(req)
		if tokenStr == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if _, err := auth.ValidateToken(tokenStr, jwtSecret); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		hub.ServeBrowserWS(w, req)
	})

	// ITSM inbound webhook — no JWT auth; connector validates via HMAC or IP allowlist
	r.Post("/api/ticketing/webhook/{configId}", h.ReceiveTicketingWebhook)

	// CI validation gate (REQ-057) — dedicated CI bearer token, not JWT.
	h.registerCIValidationRoutes(r)

	// SCIM (RFC 7644) — own per-tenant bearer-token auth, not JWT. See
	// docs/superpowers/specs/2026-07-19-phase7-scim-provisioning-design.md.
	r.Group(func(r chi.Router) {
		r.Use(h.scimAuth)
		if rateLimit != nil {
			r.Use(rateLimit)
		}
		r.Get("/scim/v2/ServiceProviderConfig", h.SCIMServiceProviderConfig)
		r.Get("/scim/v2/ResourceTypes", h.SCIMResourceTypes)
		r.Get("/scim/v2/Schemas", h.SCIMSchemas)
		r.Post("/scim/v2/Users", h.SCIMCreateUser)
		r.Get("/scim/v2/Users", h.SCIMListUsers)
		r.Get("/scim/v2/Users/{id}", h.SCIMGetUser)
		r.Put("/scim/v2/Users/{id}", h.SCIMReplaceUser)
		r.Patch("/scim/v2/Users/{id}", h.SCIMPatchUser)
		r.Delete("/scim/v2/Users/{id}", h.SCIMDeleteUser)
	})

	// Health check
	r.Get("/health", healthHandler)

	// Readiness check -- distinct from /health above: this one actually
	// reaches Postgres. Top-level, so it bypasses LicenseGate's
	// prefix-based gating the same way /health does.
	r.Get("/ready", h.handleReady)

	// Metrics -- Prometheus text-exposition format. Top-level, so it
	// bypasses LicenseGate the same way /health and /ready do. Gated by
	// h.metricsToken when configured (see WithMetricsToken).
	r.Get("/metrics", h.metricsHandler().ServeHTTP)

	// Exercise tracking — no auth; single-use tokens gate access.
	if len(tracker) > 0 && tracker[0] != nil {
		tr := tracker[0]
		r.Get("/x/open/{token}", tr.HandleOpen)
		r.Get("/x/click/{token}", tr.HandleClick)
		r.Post("/x/cred/{token}", tr.HandleCredSubmit)
		r.Post("/x/report/{token}", tr.HandleReport)
		r.Post("/x/hook/{token}", tr.HandleWebhook) // inbound webhook from external systems
	}

	// DLP exfiltration sink — no auth; a per-attempt single-use token
	// (issued at dispatch time, see internal/api/dlp_sink.go) is the sole
	// correlation mechanism. Same "no auth; single-use tokens gate access"
	// pattern as the exercise-tracking routes above.
	r.Post("/api/dlp/sink", h.DLPSink)

	// Cloud storage exfiltration channel (internal/cloudsink) -- seven
	// provider-shaped routes mimicking S3/Azure Blob/OneDrive/Google Drive/
	// Dropbox/Google Storage/Box upload requests. Same unauthenticated
	// posture as /api/dlp/sink immediately above: content/protocol
	// inspection is what's being tested, not access control. Mounted here
	// (not a separate listener) because unlike SFTP/SMTP/DNS these are all
	// HTTPS REST APIs -- there is no separate protocol to bind a port for.
	r.Mount("/cloudsink", cloudsink.Routes(h.db))

	// Webhook / code-repository exfiltration channel (internal/webhooksink)
	// -- Slack/Teams incoming-webhook shape (T1567.004) and GitHub/GitLab
	// Gist/Snippet-API shape (T1567.001). Two different ATT&CK techniques
	// because the real abuse primitives genuinely differ, not one shape
	// flattened for convenience. Same unauthenticated posture and same
	// mounted-on-the-existing-server reasoning as /cloudsink above.
	r.Mount("/webhooksink", webhooksink.Routes(h.db))

	// Telnet exfiltration channel (internal/telnetsink)
	// -- Simulated Telnet conversation via JSON, same unauthenticated
	// posture and same mounted-on-the-existing-server reasoning as
	// /cloudsink and /webhooksink above.
	r.Mount("/telnet", telnetsink.Routes(h.db))

	// Generative-AI exfiltration channel (internal/aisink) -- an
	// OpenAI-compatible chat-completion shape and a Microsoft Graph
	// connector content-ingestion shape (both T1567, parent technique --
	// no existing ATT&CK sub-technique fits a chat-completion or
	// connector-ingestion API). Never contacts a real AI vendor; same
	// unauthenticated posture and same mounted-on-the-existing-server
	// reasoning as /cloudsink and /webhooksink above.
	r.Mount("/aisink", aisink.Routes(h.db))

	// ── Authenticated endpoints (JWT required) ────────────────────────────
	r.Group(func(r chi.Router) {
		r.Use(auth.Middleware(jwtSecret))
		if rateLimit != nil {
			r.Use(rateLimit)
		}

		// CI token management (admin, CanManageCITokens)
		h.registerCITokenRoutes(r)

		// Viewer + Analyst + Admin
		r.Get("/api/agents", h.GetAgents)
		r.Get("/api/fleet/tray-icon", h.GetFleetTrayIcon)
		r.Get("/api/fleet/min-agent-version", h.GetFleetMinAgentVersion)
		r.Get("/api/fleet/response-timing-sla", h.GetFleetResponseTimingSLA)
		r.Get("/api/agent-binaries/revocations", h.ListBinaryRevocations)
		r.Get("/api/agents/legacy-migration-status", h.GetLegacyMigrationStatus)
		r.Get("/api/agents/download/{platform}", h.DownloadAgent)
		r.Get("/api/scenarios", h.ListScenarios)
		r.Get("/api/scenarios/api-bas", h.ListAPIBASScenarios)
		r.Get("/api/scenarios/library", h.ListScenarioLibrary)
		r.Get("/api/scenarios/intel-skipped", h.GetIntelSkippedActors)
		r.Get("/api/scenarios/{id}", h.GetScenario)
		r.Get("/api/ad/coverage", h.GetADCoverage)
		// WebGW industry profiles (internal/webgwefficacy), same read-only
		// shape as /api/ad/coverage: pure configuration rendered against
		// Audspect's real, current WebGW coverage data, never a computed
		// verdict of its own.
		r.Get("/api/webgw/industry-profiles", h.GetWebGWIndustryProfiles)
		r.Get("/api/webgw/industry-profiles.html", h.GetWebGWIndustryProfilesHTML)
		// Phishing BAS Mastery industry profiles (internal/phishcatalog),
		// same read-only shape as /api/webgw/industry-profiles.
		r.Get("/api/phishing/industry-profiles", h.GetPhishingIndustryProfiles)
		r.Get("/api/phishing/industry-profiles.html", h.GetPhishingIndustryProfilesHTML)
		// EmailGW coverage report (internal/emailgwefficacy), same read-only
		// shape as /api/webgw/industry-profiles: Audspect's real, current
		// EmailGW coverage data, never a computed verdict of its own. No
		// industry-profile narrative here -- emailgwefficacy deliberately
		// deferred industry profiles (its own Phase 5).
		r.Get("/api/emailgw/coverage", h.GetEmailGWCoverage)
		r.Get("/api/emailgw/coverage.html", h.GetEmailGWCoverageHTML)
		// WAF coverage report (internal/wafefficacy), same read-only
		// shape as /api/emailgw/coverage: Audspect's real, current WAF
		// BAS Mastery coverage data, never a computed verdict of its
		// own. Industry/regional profiles (internal/wafprofile) are a
		// separate surface below, mirroring WebGW's own split between
		// coverage and industry profiles.
		r.Get("/api/waf/coverage", h.GetWAFCoverage)
		r.Get("/api/waf/coverage.html", h.GetWAFCoverageHTML)
		r.Get("/api/waf/industry-profiles", h.GetWAFIndustryProfiles)
		r.Get("/api/waf/industry-profiles.html", h.GetWAFIndustryProfilesHTML)
		// WAF enterprise assessment scenarios (internal/wafassessment),
		// same read-only shape as /api/waf/coverage: each slug is a
		// fixture-backed scenario evaluation layered over the real
		// wafcatalog/wafval packages, never a claim about a deployed WAF's
		// live efficacy. Every new scenario adds one slug here -- no new
		// handler function.
		for _, slug := range []string{"exploit-prevention", "http-protocol-integrity", "api-protection", "automated-abuse", "policy-integrity", "routing-cache-integrity", "file-upload-content-trust", "detection-telemetry", "legitimate-traffic", "origin-resilience"} {
			r.Get("/api/waf/scenarios/"+slug, h.wafScenarioJSONHandler(slug))
			r.Get("/api/waf/scenarios/"+slug+".html", h.wafScenarioHTMLHandler(slug))
		}
		// All 10 scenarios above are now evaluated against a REAL, running
		// ModSecurity + OWASP CRS lab (lab/wafmodsec) instead of a fixture --
		// only the subset of each scenario's vectors its own
		// internal/wafmodsec.Run<Scenario>Live function actually drives live
		// (the rest surface through untestedVectorIds; see
		// docs/waf-mastery-qa-log.md item #1 for exactly which vectors and
		// why). Same
		// read-only, JWT-only tier as the fixture-backed routes above: the
		// live target is a fixed, operator-configured URL
		// (wafModsecLabURLEnv), never taken from the request, so there is no
		// SSRF surface from this being Viewer-reachable.
		liveScenarios := []struct {
			slug string
			run  liveScenarioRunner
		}{
			{"exploit-prevention", wafmodsec.RunExploitPreventionLive},
			{"http-protocol-integrity", wafmodsec.RunHTTPProtocolIntegrityLive},
			{"routing-cache-integrity", wafmodsec.RunRoutingCacheIntegrityLive},
			{"api-protection", wafmodsec.RunAPIProtectionLive},
			{"legitimate-traffic", wafmodsec.RunLegitimateTrafficLive},
			{"file-upload-content-trust", wafmodsec.RunFileUploadContentTrustLive},
			{"automated-abuse", wafmodsec.RunAutomatedAbuseLive},
		}
		for _, ls := range liveScenarios {
			r.Get("/api/waf/scenarios/"+ls.slug+"/live", h.wafScenarioLiveJSONHandler(ls.run))
		}
		// policy-integrity needs a SECOND WAF lab instance (a genuine
		// two-leg baseline-vs-weakened comparison), so it can't go through
		// the single-client liveScenarios loop above -- see
		// wafPolicyIntegrityLiveJSONHandler's own doc comment.
		r.Get("/api/waf/scenarios/policy-integrity/live", h.wafPolicyIntegrityLiveJSONHandler)
		// detection-telemetry needs a filesystem path to the WAF's real
		// audit log, not another HTTP client -- see
		// wafDetectionTelemetryLiveJSONHandler's own doc comment.
		r.Get("/api/waf/scenarios/detection-telemetry/live", h.wafDetectionTelemetryLiveJSONHandler)
		// origin-resilience needs THREE real targets (baseline, direct-
		// origin, weakened), so it can't go through any of the shapes
		// above either -- see wafOriginResilienceLiveJSONHandler's own
		// doc comment.
		r.Get("/api/waf/scenarios/origin-resilience/live", h.wafOriginResilienceLiveJSONHandler)
		// AV/NGAV efficacy assessment scenarios (internal/avefficacy),
		// same read-only, slug-registry shape as /api/waf/scenarios:
		// each slug is a fixture-backed scenario evaluation layered
		// over the real avcatalog/avval/avefficacy packages, never a
		// claim about a deployed AV/NGAV product's live efficacy.
		for _, slug := range []string{"av-assessment", "recovery-remediation", "multi-stage-execution", "exclusion-weakness", "degraded-protection", "security-tampering", "endpoint-health", "cross-control-attribution"} {
			r.Get("/api/av/scenarios/"+slug, h.avScenarioJSONHandler(slug))
			r.Get("/api/av/scenarios/"+slug+".html", h.avScenarioHTMLHandler(slug))
		}
		// AV/NGAV industry profiles (internal/avprofile), same read-only
		// shape as /api/waf/industry-profiles.
		r.Get("/api/av/industry-profiles", h.GetAVIndustryProfiles)
		r.Get("/api/av/industry-profiles.html", h.GetAVIndustryProfilesHTML)
		// Workstream 1 time-based metrics (MTTD/MTTR) -- real,
		// computed-on-read over email_gw_runs, split lab/customer.
		r.Get("/api/emailgw/metrics", h.GetEmailGWMetrics)
		// Workstream 3 persisted time-series snapshots -- real history
		// from StartEmailGWMetricsScheduler, never recomputed here.
		r.Get("/api/emailgw/metrics/history", h.GetEmailGWMetricsHistory)
		// Workstream 2 unified customer-facing report -- composes
		// coverage, runs summary, metrics, and campaign outcomes.
		r.Get("/api/emailgw/report", h.GetEmailGWReport)
		// AV/NGAV ransomware-precursor bridge: points at the real, already-
		// integrated ransomware mastery evidence pipeline (internal/rwevidence,
		// internal/rwscore) instead of a second, duplicate evaluator.
		r.Get("/api/av/ransomware-precursor-coverage", h.GetAVRansomwarePrecursorCoverage)
		// AD coverage assessment report, from the same admatrix.Report() data as
		// /api/ad/coverage: PDF (primary), HTML, and JSON (secondary). Read-only.
		r.Get("/api/ad/assessment.pdf", h.GetADAssessmentPDF)
		r.Get("/api/ad/assessment.html", h.GetADAssessmentHTML)
		r.Get("/api/ad/assessment.json", h.GetADAssessmentJSON)
		// Admin-only: inventories the live ART/Caldera libraries for the AD
		// primitive set (read-only; reuses the ART content-status permission).
		r.With(auth.RequirePermission(auth.CanViewARTContentStatus)).Get("/api/ad/content-inventory", h.GetADContentInventory)
		r.Get("/api/content-registry/content/{id}/versions", h.ListContentVersions)
		r.Get("/api/content-registry/versions/{vid}", h.GetContentVersion)
		r.Get("/api/content-registry/runs/{runId}/drift", h.GetRunDrift)
		r.Get("/api/content-registry/runs/{runId}/content", h.GetRunContent)
		r.Get("/api/scenarios/runs", h.ListScenarioRuns)
		r.Get("/api/cloud-runs", h.ListCloudRuns)
		r.Get("/api/cloud-scenarios", h.ListCloudScenarios)
		r.Get("/api/cloud-campaigns", h.ListCloudCampaigns)
		r.Get("/api/cloud-runs/{id}", h.GetCloudRun)
		r.Get("/api/cloud-campaigns/{id}", h.GetCloudCampaign)
		// Pipeline injection approvals. Every route needs CanApprovePipelineInjection; the handlers
		// enforce the permission for each approval kind again.
		r.With(auth.RequireAnyPermission(auth.CanApprovePipelineInjection, auth.CanApprovePipelineCleanup)).Post("/api/pipeline-approvals", h.CreatePipelineApproval)
		r.With(auth.RequireAnyPermission(auth.CanApprovePipelineInjection, auth.CanApprovePipelineCleanup)).Get("/api/pipeline-approvals/{id}", h.GetPipelineApproval)
		r.With(auth.RequireAnyPermission(auth.CanApprovePipelineInjection, auth.CanApprovePipelineCleanup)).Post("/api/pipeline-approvals/{id}/approve", h.ApprovePipelineApproval)
		r.With(auth.RequireAnyPermission(auth.CanApprovePipelineInjection, auth.CanApprovePipelineCleanup)).Post("/api/pipeline-approvals/{id}/refuse", h.RefusePipelineApproval)
		r.With(auth.RequirePermission(auth.CanApprovePipelineCleanup)).Post("/api/pipeline-approvals/{id}/execute-cleanup", h.ExecuteCleanupApproval)
		r.With(auth.RequirePermission(auth.CanApprovePipelineInjection)).Post("/api/pipeline-approvals/{id}/execute-injection", h.ExecuteInjectionApproval)
		r.With(auth.RequirePermission(auth.CanApprovePipelineCleanup)).Get("/api/pipeline-approvals/unresolved-cleanups", h.ListUnresolvedCleanups)
		r.With(auth.RequirePermission(auth.CanApprovePipelineCleanup)).Post("/api/pipeline-approvals/unresolved-cleanups/{executionId}/reconcile", h.ReconcileCleanupExecution)
		r.With(auth.RequirePermission(auth.CanApprovePipelineCleanup)).Get("/api/pipeline-approvals/unresolved-cleanups/{executionId}/check", h.CheckCleanupExecution)
		r.Get("/api/emailgw-runs", h.ListEmailGWRuns)
		r.Get("/api/emailgw-runs/summary", h.GetEmailGWRunsSummary)
		r.Get("/api/emailgw-runs/{id}", h.GetEmailGWRun)
		r.Get("/api/phishing-runs", h.ListPhishingRuns)
		r.Get("/api/phishing-runs/{id}", h.GetPhishingRun)
		r.Get("/api/phishing-runs/{id}/report", h.GetPhishingRunReport)
		r.Get("/api/emailgw-campaigns", h.ListEmailGWCampaigns)
		r.Get("/api/emailgw-campaigns/{id}", h.GetEmailGWCampaign)
		r.Get("/api/killchain/campaigns", h.ListKillChainCampaigns)
		r.Get("/api/killchain/campaigns/{id}", h.GetKillChainCampaign)
		r.Get("/api/killchain/coverage", h.GetKillChainCoverage)
		r.Get("/api/network-discovery-runs", h.ListNetworkDiscoveryRuns)
		r.Get("/api/network-discovery-runs/{id}", h.GetNetworkDiscoveryRun)
		r.Get("/api/dns-security-checks", h.ListDNSSecurityCheckRuns)
		r.Get("/api/dns-security-checks/{id}", h.GetDNSSecurityCheckRun)
		r.Get("/api/transport-security-checks", h.ListTransportSecurityCheckRuns)
		r.Get("/api/transport-security-checks/{id}", h.GetTransportSecurityCheckRun)
		r.Get("/api/network-policy-imports", h.ListNetworkPolicyImports)
		r.Get("/api/network-policy-imports/{id}", h.GetNetworkPolicyImport)
		r.Get("/api/network-reachability-comparisons", h.GetNetworkReachabilityComparison)
		r.Get("/api/network-topology-imports", h.ListNetworkTopologyImports)
		r.Get("/api/network-topology-imports/{id}", h.GetNetworkTopologyImport)
		r.Get("/api/cloud-topology-imports", h.ListCloudTopologyImports)
		r.Get("/api/cloud-topology-imports/{id}", h.GetCloudTopologyImport)
		r.Get("/api/remote-access-imports", h.ListRemoteAccessImports)
		r.Get("/api/remote-access-imports/{id}", h.GetRemoteAccessImport)
		r.Post("/api/panos-exposure/assess", h.AssessPANOSExposure)
		r.Get("/api/ot-safety-imports", h.ListOTSafetyImports)
		r.Get("/api/ot-safety-imports/{id}", h.GetOTSafetyImport)
		r.Get("/api/zone-isolation-imports", h.ListZoneIsolationImports)
		r.Get("/api/zone-isolation-imports/{id}", h.GetZoneIsolationImport)
		r.Get("/api/regulatory-obligations", h.ListRegulatoryObligations)
		r.Get("/api/regulatory-obligations/{id}", h.GetRegulatoryObligation)
		r.Get("/api/regulatory-evidence-snapshots", h.ListEvidenceSnapshots)
		r.Get("/api/regulatory-evidence-snapshots/{id}", h.GetEvidenceSnapshot)
		r.Get("/api/target-scope-imports", h.ListTargetScopeImports)
		r.Get("/api/target-scope-imports/{id}", h.GetTargetScopeImport)
		r.Get("/api/network-control-expectations", h.ListNetworkControlExpectationImports)
		r.Get("/api/network-control-expectations/{id}", h.GetNetworkControlExpectationImport)
		r.Get("/api/scenarios/runs/{runId}/report", h.GetRunReport)
		r.Get("/api/scenarios/runs/{runId}/report.json", h.GetRunReportData)
		r.Get("/api/scenarios/runs/{runId}/attackflow", h.GetRunAttackFlow)
		r.Get("/api/scenarios/runs/{runId}/variant-coverage", h.GetVariantCoverageReport)
		r.Get("/api/scenarios/runs/{runId}/variant-coverage/{techniqueId}", h.GetVariantMatrix)
		r.Get("/api/scenarios/runs/{runId}/export", h.ExportRunJSON)
		r.Get("/api/scenarios/runs/{runId}/events", h.ListRunEvents)
		r.Get("/api/scenarios/runs/{runId}/pdf", h.GetRunPDF)
		r.Get("/api/scenarios/runs/{runId}/forensic.csv", h.GetRunForensicCSV)
		r.Get("/api/scenarios/runs/{runId}/iocs", h.GetRunIOCs)
		r.Get("/api/scenarios/runs/{runId}/rw-score", h.GetRunRWScore)
		r.Get("/api/scenarios/runs/{runId}/double-extortion-correlation", h.GetDoubleExtortionCorrelation)
		r.Get("/api/scenarios/runs/{runId}/detection-response-effectiveness", h.GetDetectionResponseEffectiveness)
		r.Get("/api/runs/{runId}/response-timing", h.GetRunResponseTiming)
		r.Get("/api/scenarios/runs/{runId}/ransomware-efficacy", h.GetRansomwareEfficacy)
		r.Get("/api/scenarios/runs/{runId}/exfil-chain", h.GetExfilChain)
		r.Get("/api/campaigns", h.ListCampaigns)
		r.Get("/api/campaigns/{id}", h.GetCampaign)
		r.Get("/api/campaigns/{id}/summary", h.CampaignSummary)
		r.Get("/api/campaigns/{id}/report", h.GetCampaignReport)
		r.Get("/api/campaigns/{id}/pdf", h.GetCampaignPDF)
		r.Get("/api/campaigns/{id}/forensic.csv", h.GetCampaignCSV)
		r.Get("/api/findings", h.ListFindings)
		r.Get("/api/findings/{id}", h.GetFinding)
		r.Get("/api/findings/{id}/tickets", h.GetFindingTickets)
		r.Get("/api/remediations", h.ListRemediations)
		r.Get("/api/remediations/by-endpoint", h.ListRemediationsByEndpoint)
		r.Get("/api/ticketing/candidates", h.ListTicketCandidates)
		r.Get("/api/ticketing/revalidation", h.RevalidationStatus)
		r.Get("/api/ticketing/summary", h.TicketingSummary)
		r.Get("/api/reports", h.ListReports)
		r.Post("/api/reports", h.CreateReport)
		r.Get("/api/agents/{agentId}/logs/operational", h.GetOpLogs)
		r.Get("/api/agents/{agentId}/logs/security", h.GetSecLogs)
		r.Get("/api/agents/{agentId}/telemetry", h.GetTelemetry)

		// Detection Rule Library — read-only, Viewer+.
		r.Get("/api/rules", h.ListRules)
		r.Get("/api/rules/{id}", h.GetRule)
		r.Get("/api/rules/search", h.SearchRules)
		r.Get("/api/rules/technique/{id}", h.RulesByTechnique)
		r.Get("/api/rules/export", h.ExportRule)

		// Viewer+ — safe read-only simulation makes no changes to the endpoint
		r.Post("/api/scan/safe/{agentId}", h.SafeScan)

		// Live framework catalogs — drive the real-time sweep counts and the
		// selectable technique/ability picker. Read-only, Viewer+.
		r.Get("/api/art/techniques", h.GetARTTechniques)
		r.Get("/api/art/atomics", h.GetARTAtomics)
		r.Get("/api/caldera/techniques", h.GetCalderaTechniques)
		r.Get("/api/caldera/abilities", h.GetCalderaAbilities)
		r.Get("/api/techniques/unified", h.GetUnifiedTechniques)
		r.Get("/api/techniques/catalog", h.GetTechniqueCatalog)
		r.Get("/api/threats/exposure", h.GetThreatExposure)

		// Crypto profile — read-only; useful for customer security reviews.
		r.Get("/api/crypto/info", h.GetCryptoInfo)

		// Coverage Analytics — aggregate prevention/detection breakdown across runs.
		r.Get("/api/coverage/analytics", h.GetCoverageAnalytics)

		// Technique Coverage -- content-existence matrix (simulation/detection
		// profile/purple exercise/compliance mapping), distinct from
		// /api/coverage/analytics above (run-result aggregation).
		r.Get("/api/coverage/matrix", h.CoverageMatrix)
		r.Get("/api/coverage/actors", h.CoverageActors)

		// Threat Prioritization -- standing, fleet-wide, per-actor composite
		// score (distinct from /api/coverage/matrix's technique-level view
		// and /api/recommend/simulations' technique-level ranking).
		r.Get("/api/threat-priority/actors", h.ThreatPriorityActors)
		r.Get("/api/threat-priority/actors/{name}", h.ThreatPriorityActorDetail)

		// Threat Intel Summary -- fleet-wide posture combining the above
		// per-actor scoring with KEV exposure, for dashboard consumption.
		r.Get("/api/analytics/threat-intel-summary", h.GetThreatIntelSummary)
		r.Get("/api/analytics/factory-health", h.GetFactoryHealth)
		r.Get("/api/intel/threats/{id}/tcv", h.GetThreatTCV)
		r.Get("/api/intel/factory/sla", h.GetFactorySLA)

		// Endpoint Posture -- fleet-wide agent health + derived EPP isolation
		// state, for dashboard consumption. Last of the 7 analytics categories.
		r.Get("/api/analytics/endpoint-posture", h.GetEndpointPosture)

		// IOC Registry -- flat search over the canonical IOC model
		// (Phase 0+A of the IOC handling initiative).
		r.Get("/api/iocs", h.GetIOCs)
		r.Get("/api/analytics/iocs", h.GetIOCAnalytics)
		r.With(auth.RequirePermission(auth.CanManageIOCs)).Post("/api/iocs/{id}/suppress", h.SetIOCSuppressed)
		r.With(auth.RequirePermission(auth.CanManageIOCs)).Post("/api/iocs/import", h.ImportIOCs)

		// Intelligence Expansion -- MISP/OpenCTI-sourced Campaigns/Malware/Tools
		// (distinct from /api/threat-priority's actor-level scoring).
		r.Get("/api/intelligence/campaigns", h.IntelligenceCampaigns)
		r.Get("/api/intelligence/malware", h.IntelligenceMalware)
		r.Get("/api/intelligence/tools", h.IntelligenceTools)
		r.Get("/api/knowledge-graph/{type}/{id}", h.KnowledgeGraphNeighborhood)

		// Intelligence Correlation Engine -- Phase 1 (backend). One queryable
		// layer over Threat Intel + IOC Pipeline + Scenario Engine + Detection
		// Validation. See docs/superpowers/specs/2026-08-05-intelligence-correlation-engine-design.md.
		r.Get("/api/correlation/technique/{id}", h.CorrelateTechnique)
		r.Get("/api/correlation/actor/{name}", h.CorrelateActor)
		r.Get("/api/correlation/ioc/{id}", h.CorrelateIOC)

		r.Get("/api/search", h.Search)
		r.With(auth.RequirePermission(auth.CanReindexSearch)).Post("/api/search/reindex", h.SearchReindex)
		r.Post("/api/search/select", h.SearchSelect)
		r.Post("/api/search/favorite", h.SearchFavorite)
		r.Get("/api/search/recents", h.SearchRecents)
		r.Get("/api/search/operators", h.SearchOperators)

		// Threat Intelligence — readiness, KEV pack suggestions, EPSS priority scoring, and trends.
		r.Get("/api/ti/readiness", h.GetTIReadiness)
		r.Get("/api/ti/readiness/history", h.GetTIReadinessHistory)
		r.Get("/api/ti/readiness/org", h.GetTIReadinessOrg)
		r.Get("/api/ti/suggest-pack", h.GetSuggestPack)
		r.Get("/api/ti/priority", h.GetTIPriority)

		// Adversary template catalog — curated playbooks mixing BAS + ART + Caldera.
		r.Get("/api/adversary-templates", h.GetAdversaryTemplates)
		r.Get("/api/caldera/adversaries", h.GetCalderaAdversaries)
		r.Get("/api/caldera/adversaries/{adversaryId}", h.GetCalderaAdversary)
		r.Get("/api/posture/catalog", h.GetPostureCatalog)

		// ATT&CK Coverage matrix — authoritative enterprise structure + per-technique
		// enrichment; coverage status is overlaid client-side from run data.
		r.Get("/api/attack/matrix", h.AttackMatrix)
		r.Get("/api/attack/technique/{id}", h.AttackTechnique)

		// Attack Path Validation — fleet lateral-movement graph summary.
		r.Get("/api/attackpath/summary", h.GetAttackPathSummary)
		r.Get("/api/attackpath/history", h.GetAttackPathHistory)
		r.Get("/api/attackpath/assets", h.GetAttackPathAssets)
		r.Get("/api/attackpath/schedule", h.GetAttackPathSchedule)
		r.Get("/api/attackpath/subnet/{agentId}", h.GetAttackPathSubnet)
		r.Get("/api/attackpath/jobs", h.ListAttackPathJobs)
		r.Get("/api/attackpath/jobs/{id}", h.GetAttackPathJob)
		r.Get("/api/attackpath/correlation", h.GetAttackPathCorrelation)
		r.Get("/api/controlhealth/summary", h.GetControlHealthSummary)
		r.Get("/api/agents/{agentId}/risk", h.GetAgentRisk)
		r.Get("/api/agents/risk-summary", h.GetAgentRiskSummary)
		r.Get("/api/exposure/assets", h.GetExposureAssets)
		r.Get("/api/exposure/assets/{hostKey}", h.GetExposureAsset)

		// Executive Dashboard — Phase 6. Fleet-wide risk/exposure/detection
		// trends, read-only (Viewer+).
		r.Get("/api/dashboard/current", h.GetDashboardCurrent)
		r.Get("/api/dashboard/trends", h.GetDashboardTrends)

		// Recommendation Engine — Phase 6. Best-next-simulation ranking,
		// read-only (Viewer+).
		r.Get("/api/recommend/simulations", h.GetRecommendedSimulations)

		// Predictive Risk — Phase 6. Risk-score forecast + exposure windows,
		// read-only (Viewer+).
		r.Get("/api/predict/risk", h.GetPredictRisk)

		// OpenAEV Connector — read-only, Viewer+.
		r.Get("/api/openaev/status", h.GetOpenAEVStatus)
		r.Get("/api/openaev/scenarios", h.ListOpenAEVScenarios)
		r.Get("/api/openaev/scenarios/{id}", h.GetOpenAEVScenario)

		// Analyst + Admin only — can trigger scans, run scenarios, and
		// author custom scenarios from the dashboard. Gated per-route since
		// the 2026-07-18 RBAC permission expansion (see
		// docs/superpowers/specs/2026-07-18-phase7-rbac-permission-expansion-design.md).
		r.With(auth.RequirePermission(auth.CanTriggerScan)).Post("/api/scan/{agentId}", h.TriggerScan)
		r.With(auth.RequirePermission(auth.CanCollectAttackPath)).Post("/api/attackpath/collect/{agentId}", h.DispatchAttackPathCollect)
		r.With(auth.RequirePermission(auth.CanCreateAttackPathJob)).Post("/api/attackpath/jobs", h.CreateAttackPathJob)
		r.With(auth.RequirePermission(auth.CanCancelAttackPathJob)).Post("/api/attackpath/jobs/{id}/cancel", h.CancelAttackPathJob)
		r.With(auth.RequirePermission(auth.CanRetryAttackPathJob)).Post("/api/attackpath/jobs/{id}/retry", h.RetryAttackPathJob)
		r.With(auth.RequirePermission(auth.CanSetAttackPathAsset)).Post("/api/attackpath/assets", h.SetAttackPathAsset)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/scenarios/{id}/run", h.RunScenario)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/cloud-runs", h.TriggerCloudPlanRun)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/cloud-scenario-runs", h.TriggerCloudScenarioRun)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/cloud-preflight", h.TriggerCloudPreflight)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/cloud-probes", h.TriggerCloudProbe)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/cloud-campaigns", h.CreateCloudCampaign)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/emailgw-runs", h.TriggerEmailGWRun)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/phishing-runs", h.TriggerPhishingRun)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/emailgw-campaigns", h.TriggerEmailGWCampaign)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/emailgw-campaigns/{id}/cancel", h.CancelEmailGWCampaignHandler)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/killchain/campaigns", h.CreateKillChainCampaign)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/killchain/campaigns/{id}/advance", h.AdvanceKillChainCampaign)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/killchain/coverage/proofs", h.RecordKillChainProof)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/killchain/runs/{runId}/ground-truth", h.RecordKillChainGroundTruth)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/network-discovery-runs", h.TriggerNetworkDiscoveryRun)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/dns-security-checks", h.TriggerDNSSecurityCheckRun)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/transport-security-checks", h.TriggerTransportSecurityCheckRun)
		r.With(auth.RequirePermission(auth.CanImportNetworkPolicy)).Post("/api/network-policy-imports", h.CreateNetworkPolicyImport)
		r.With(auth.RequirePermission(auth.CanImportNetworkPolicy)).Post("/api/network-policy-evaluations", h.EvaluateNetworkPolicy)
		r.With(auth.RequirePermission(auth.CanImportNetworkTopology)).Post("/api/network-topology-imports", h.CreateNetworkTopologyImport)
		r.With(auth.RequirePermission(auth.CanImportCloudTopology)).Post("/api/cloud-topology-imports", h.CreateCloudTopologyImport)
		r.With(auth.RequirePermission(auth.CanImportRemoteAccessTopology)).Post("/api/remote-access-imports", h.CreateRemoteAccessImport)
		r.With(auth.RequirePermission(auth.CanImportOTSafetyConfig)).Post("/api/ot-safety-imports", h.CreateOTSafetyImport)
		r.With(auth.RequirePermission(auth.CanImportZoneIsolationConfig)).Post("/api/zone-isolation-imports", h.CreateZoneIsolationImport)
		r.With(auth.RequirePermission(auth.CanImportZoneIsolationConfig)).Post("/api/isolation-checks", h.FindIsolationChecks)
		r.With(auth.RequirePermission(auth.CanManageRegulatoryObligations)).Post("/api/regulatory-obligations", h.CreateRegulatoryObligation)
		r.With(auth.RequirePermission(auth.CanManageRegulatoryObligations)).Post("/api/regulatory-evidence-snapshots", h.CreateEvidenceSnapshot)
		r.With(auth.RequirePermission(auth.CanImportTargetScope)).Post("/api/target-scope-imports", h.CreateTargetScopeImport)
		r.With(auth.RequirePermission(auth.CanImportNetworkControlExpectation)).Post("/api/network-control-expectations", h.CreateNetworkControlExpectationImport)
		r.With(auth.RequirePermission(auth.CanImportNetworkTopology)).Post("/api/network-paths", h.FindNetworkPaths)
		r.With(auth.RequirePermission(auth.CanImportCloudTopology)).Post("/api/cloud-paths", h.FindCloudPaths)
		r.With(auth.RequirePermission(auth.CanImportRemoteAccessTopology)).Post("/api/remote-access-paths", h.FindRemoteAccessPaths)
		r.With(auth.RequirePermission(auth.CanImportNetworkControlExpectation)).Post("/api/network-control-verifications", h.VerifyNetworkControlExpectations)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/backup-assurance/assessments", h.TriggerBackupAssuranceAssessment)
		r.Get("/api/backup-assurance/assessments/{assessmentId}", h.GetBackupAssuranceAssessment)
		r.With(auth.RequirePermission(auth.CanRunCalderaAdversary)).Post("/api/caldera/adversaries/{adversaryId}/run", h.RunCalderaAdversary)
		r.With(auth.RequirePermission(auth.CanRunAdversaryTemplate)).Post("/api/adversary-templates/{id}/run", h.RunAdversaryTemplate)
		r.With(auth.RequirePermission(auth.CanCancelScenarioRun)).Post("/api/scenarios/runs/{runId}/cancel", h.CancelRun)
		r.With(auth.RequirePermission(auth.CanCancelScenarioRun)).Post("/api/scenarios/runs/{runId}/pause", h.PauseRun)
		r.With(auth.RequirePermission(auth.CanCancelScenarioRun)).Post("/api/scenarios/runs/{runId}/resume", h.ResumeRun)
		// SIEM Correlation — trigger and results (Analyst+)
		r.With(auth.RequirePermission(auth.CanCorrelateSIEM)).Post("/api/siem/correlate/{runId}", h.TriggerSIEMCorrelation)
		r.With(auth.RequirePermission(auth.CanViewSIEMCorrelations)).Get("/api/siem/correlations/{runId}", h.GetSIEMCorrelations)
		// Detection Verification — manual trigger (Analyst+)
		r.With(auth.RequirePermission(auth.CanRunDetectionVerification)).Post("/api/detectverify/run/{runId}", h.TriggerDetectionVerification)
		r.With(auth.RequirePermission(auth.CanLookupIOC)).Get("/api/threatintel/lookup", h.LookupIOC)
		r.With(auth.RequirePermission(auth.CanCreateCampaign)).Post("/api/campaigns", h.CreateCampaign)
		r.With(auth.RequirePermission(auth.CanStopCampaign)).Post("/api/campaigns/{id}/stop", h.StopCampaign)
		r.With(auth.RequirePermission(auth.CanStopCampaign)).Post("/api/campaigns/{id}/pause", h.PauseCampaign)
		r.With(auth.RequirePermission(auth.CanStopCampaign)).Post("/api/campaigns/{id}/resume", h.ResumeCampaign)
		r.With(auth.RequirePermission(auth.CanSetFindingStatus)).Post("/api/findings/{id}/status", h.SetFindingStatus)
		r.With(auth.RequirePermission(auth.CanPushToITSM)).Post("/api/ticketing/push", h.PushFindingToITSM)
		r.With(auth.RequirePermission(auth.CanBulkPushToITSM)).Post("/api/ticketing/push/bulk", h.BulkPushToITSM)

		// Custom scenario builder
		r.With(auth.RequirePermission(auth.CanCreateScenario)).Post("/api/scenarios", h.CreateScenario)
		r.With(auth.RequirePermission(auth.CanUploadScenario)).Post("/api/scenarios/upload", h.UploadScenario)
		r.With(auth.RequirePermission(auth.CanCloneScenario)).Post("/api/scenarios/{id}/clone", h.CloneScenario)
		r.With(auth.RequirePermission(auth.CanUpdateScenario)).Put("/api/scenarios/{id}", h.UpdateScenario)
		r.With(auth.RequirePermission(auth.CanDeleteScenario)).Delete("/api/scenarios/{id}", h.DeleteScenario)

		// Content import: Sigma/YARA rules and chains become DRAFTS that cannot run until an Admin approves them
		// (content:transition). Importing needs only scenario-creation rights.
		r.With(auth.RequirePermission(auth.CanCreateScenario)).Post("/api/content-import/sigma", h.ImportSigma)
		r.With(auth.RequirePermission(auth.CanCreateScenario)).Post("/api/content-import/yara", h.ImportYARA)
		r.With(auth.RequirePermission(auth.CanCreateScenario)).Post("/api/content-import/chain", h.ImportChain)
		r.With(auth.RequirePermission(auth.CanCreateScenario)).Get("/api/content-import/drafts", h.ListImportDrafts)
		r.With(auth.RequirePermission(auth.CanCreateScenario)).Get("/api/content-import/drafts/{id}", h.GetImportDraft)
		r.With(auth.RequirePermission(auth.CanTransitionContent)).Post("/api/content-import/drafts/{id}/approve", h.ApproveImportDraft)
		r.With(auth.RequirePermission(auth.CanTransitionContent)).Post("/api/content-import/drafts/{id}/reject", h.RejectImportDraft)
		r.With(auth.RequirePermission(auth.CanViewContentArtifact)).Get("/api/content-registry/versions/{vid}/artifact", h.GetContentArtifact)
		r.With(auth.RequirePermission(auth.CanTransitionContent)).Post("/api/content-registry/versions/{vid}/transition", h.TransitionContentVersion)
		r.With(auth.RequirePermission(auth.CanViewContentMigrationReport)).Get("/api/content-registry/migration-report", h.GetContentMigrationReport)
		r.With(auth.RequirePermission(auth.CanResolveActorIdentity)).Get("/api/intel/actor-resolutions", h.ListActorResolutions)
		r.With(auth.RequirePermission(auth.CanResolveActorIdentity)).Post("/api/intel/actor-resolutions/{id}", h.DecideActorResolution)
		r.With(auth.RequirePermission(auth.CanManageSourceTrust)).Post("/api/intel/sources/{id}/trust", h.SetSourceTrust)
		r.With(auth.RequirePermission(auth.CanLinkContentThreat)).Post("/api/content/{contentId}/versions/{n}/threats", h.LinkContentThreat)
		r.With(auth.RequirePermission(auth.CanManageComponents)).Post("/api/content-registry/components/promote", h.PromoteComponent)
		r.With(auth.RequirePermission(auth.CanManageComponents)).Post("/api/content-registry/components/reference", h.ReferenceComponent)
		r.With(auth.RequirePermission(auth.CanManageComponents)).Post("/api/content-registry/compose", h.ComposeContent)

		// Variant executor — multi-variant technique execution
		r.With(auth.RequirePermission(auth.CanGenerateVariants)).Post("/api/variants/generate", h.GenerateVariants)
		r.With(auth.RequirePermission(auth.CanRunVariants)).Post("/api/variants/run", h.RunVariants)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/variants/run/{id}", h.GetVariantRun)
		r.With(auth.RequirePermission(auth.CanViewVariantCoverage)).Get("/api/variants/coverage", h.GetVariantCoverage)

		// API BAS stored results (read-only). Authorization is the permission; installs are isolated by database.
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/runs", h.ListAPIBASRuns)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/runs/{id}", h.GetAPIBASRun)
		r.With(auth.RequirePermission(auth.CanManageAPIBASTargets)).Post("/api/apibas/targets", h.CreateAPIBASTarget)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/targets", h.ListAPIBASTargets)
		r.With(auth.RequirePermission(auth.CanRunAPIBAS)).Post("/api/apibas/jobs", h.SubmitAPIBASJob)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/jobs", h.ListAPIBASJobs)
		r.With(auth.RequirePermission(auth.CanViewSegmentation)).Get("/api/segmentation/packs", h.ListSegmentationPacks)
		r.With(auth.RequirePermission(auth.CanRunSegmentation)).Post("/api/segmentation/runs", h.SubmitSegmentationRun)
		r.With(auth.RequirePermission(auth.CanViewSegmentation)).Get("/api/segmentation/runs", h.ListSegmentationRuns)
		r.With(auth.RequirePermission(auth.CanViewSegmentation)).Get("/api/segmentation/runs/{id}", h.GetSegmentationRun)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/jobs/{id}", h.GetAPIBASJob)
		r.With(auth.RequirePermission(auth.CanRunAPIBAS)).Post("/api/apibas/jobs/{id}/cancel", h.CancelAPIBASJob)
		r.With(auth.RequirePermission(auth.CanRunAPIBAS)).Post("/api/apibas/approvals", h.RequestAPIBASApproval)
		r.With(auth.RequirePermission(auth.CanApproveAPIBASProduction)).Post("/api/apibas/approvals/{id}/approve", h.ApproveAPIBASApproval)
		r.With(auth.RequirePermission(auth.CanApproveAPIBASProduction)).Post("/api/apibas/approvals/{id}/revoke", h.RevokeAPIBASApproval)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/approvals", h.ListAPIBASApprovals)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/approvals/{id}", h.GetAPIBASApproval)
		r.With(auth.RequirePermission(auth.CanManageAPIBASTargets)).Post("/api/apibas/targets/{id}/inventory", h.ImportAPIBASInventory)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/targets/{id}/inventory", h.GetAPIBASInventory)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/targets/{id}/inventory/versions", h.ListAPIBASInventoryVersions)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Post("/api/apibas/targets/{id}/inventory/drift", h.DriftAPIBASInventory)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Post("/api/apibas/targets/{id}/binding/plan", h.PlanAPIBASBinding)
		r.With(auth.RequirePermission(auth.CanManageAPIBASTargets)).Put("/api/apibas/targets/{id}/binding", h.SaveAPIBASBinding)
		r.With(auth.RequirePermission(auth.CanManageAPIBASTargets)).Get("/api/apibas/targets/{id}/binding", h.GetAPIBASBinding)
		r.With(auth.RequirePermission(auth.CanManageAPIBASTargets)).Delete("/api/apibas/targets/{id}/binding", h.DeleteAPIBASBinding)
		r.With(auth.RequirePermission(auth.CanRunAPIBAS)).Post("/api/apibas/targets/{id}/binding/jobs", h.RunAPIBASBinding)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/targets/{id}/jobs", h.ListAPIBASTargetJobs)
		r.With(auth.RequirePermission(auth.CanManageAPIBASTargets)).Put("/api/apibas/targets/{id}/schedule", h.SaveAPIBASSchedule)
		r.With(auth.RequirePermission(auth.CanViewAPIBASRuns)).Get("/api/apibas/targets/{id}/schedule", h.GetAPIBASSchedule)
		r.With(auth.RequirePermission(auth.CanManageAPIBASTargets)).Delete("/api/apibas/targets/{id}/schedule", h.DeleteAPIBASSchedule)
		// Aleef API discovery (separate licence add-on, license.ProductAleef via productPrefixes).
		r.With(auth.RequirePermission(auth.CanAuthorizeAleef)).Post("/api/aleef/engagements", h.CreateAleefEngagement)
		r.With(auth.RequirePermission(auth.CanRunAleef)).Post("/api/aleef/runs", h.StartAleefRun)
		r.With(auth.RequirePermission(auth.CanRunAleef)).Post("/api/aleef/velocity-probes", h.StartAleefVelocityProbe)
		r.With(auth.RequirePermission(auth.CanRunAleef)).Post("/api/aleef/agent-runs", h.StartAIAgentRun)
		r.With(auth.RequirePermission(auth.CanViewAleef)).Get("/api/aleef/agent-runs/{runId}", h.GetAIAgentRun)
		r.With(auth.RequirePermission(auth.CanRunAleef)).Post("/api/aleef/agent-runs/{runId}/attempts/{attemptId}/override", h.OverrideAIAgentAttempt)
		r.With(auth.RequirePermission(auth.CanViewAleef)).Get("/api/aleef/runs/{id}", h.GetAleefRun)
		r.With(auth.RequirePermission(auth.CanRunAleef)).Post("/api/aleef/runs/{id}/stop", h.StopAleefRun)
		r.With(auth.RequirePermission(auth.CanViewAleef)).Get("/api/aleef/findings", h.ListAleefFindings)
		r.With(auth.RequirePermission(auth.CanViewAleef)).Get("/api/aleef/findings/{id}/regression", h.GetAleefRegression)
		r.With(auth.RequirePermission(auth.CanRunAleef)).Post("/api/aleef/findings/{id}/prior-knowledge", h.SetAleefPriorKnowledge)
		r.With(auth.RequirePermission(auth.CanViewVariantStats)).Get("/api/variants/stats", h.GetVariantStats)

		// Full Variant Sweep — server-owned orchestration
		r.With(auth.RequirePermission(auth.CanRunVariants)).Post("/api/vex/sweeps", h.CreateVexSweep)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/vex/sweeps/active", h.GetActiveVexSweep)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/vex/sweeps/{id}", h.GetVexSweep)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/vex/sweeps/{id}/runs", h.GetVexSweepRuns)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/vex/sweeps/{id}/report", h.GetSweepReport)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/vex/sweeps/{id}/pdf", h.GetSweepPDF)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/vex/sweeps", h.ListVexSweeps)
		r.With(auth.RequirePermission(auth.CanCancelScenarioRun)).Post("/api/vex/sweeps/{id}/cancel", h.CancelVexSweep)

		// Endpoint Mastery Full Sweep — server-owned sequential orchestration
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/em/sweeps", h.CreateEMSweep)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/em/sweeps/active", h.GetActiveEMSweep)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/em/sweeps/{id}", h.GetEMSweep)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/em/sweeps/{id}/runs", h.GetEMSweepRuns)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/em/sweeps/{id}/report", h.GetEMSweepReport)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/em/sweeps/{id}/pdf", h.GetEMSweepPDF)
		r.With(auth.RequirePermission(auth.CanViewVariantRun)).Get("/api/em/sweeps", h.ListEMSweeps)
		r.With(auth.RequirePermission(auth.CanCancelScenarioRun)).Post("/api/em/sweeps/{id}/cancel", h.CancelEMSweep)

		// Backup & Recovery — console requests, host worker executes.
		// See docs/superpowers/specs/2026-08-17-backup-recovery-design.md.
		r.With(auth.RequirePermission(auth.CanManageBackups)).Post("/api/backups", h.CreateBackupJob)
		r.With(auth.RequirePermission(auth.CanManageBackups)).Get("/api/backups", h.ListBackupJobs)
		r.With(auth.RequirePermission(auth.CanManageBackups)).Get("/api/backups/{id}", h.GetBackupJob)
		r.With(auth.RequirePermission(auth.CanManageBackups)).Post("/api/backups/{id}/restore-marker", h.CreateRestoreMarker)

		// Payload families (Phase 3) — mutation/delete is Admin only (see below)
		r.With(auth.RequirePermission(auth.CanListPayloadFamilies)).Get("/api/payload-families", h.GetPayloadFamilies)
		r.With(auth.RequirePermission(auth.CanViewPayloadFamily)).Get("/api/payload-families/{techniqueId}", h.GetTechniqueFamilies)

		// Exercise Engine — Analyst+ can run and observe exercises.
		r.With(auth.RequirePermission(auth.CanLaunchExerciseExecution)).Post("/api/exercises/executions/{id}/launch", h.LaunchExerciseExecution)
		r.With(auth.RequirePermission(auth.CanAbortExerciseExecution)).Post("/api/exercises/executions/{id}/abort", h.AbortExerciseExecution)
		r.With(auth.RequirePermission(auth.CanApproveExerciseStep)).Post("/api/exercises/executions/{id}/steps/{stepId}/approve", h.ApproveExerciseStep)
		// Kubernetes state-changing scenarios: request and execute for analysts and admins; approve for admins only.
		r.With(auth.RequirePermission(auth.CanRequestK8sScenario)).Get("/api/k8s-scenarios/runs", h.ListK8sRuns)
		// Cluster registry: anyone who can request may read it; only an administrator registers a cluster and sets its class.
		r.With(auth.RequirePermission(auth.CanRequestK8sScenario)).Get("/api/k8s-scenarios/clusters", h.ListK8sClusters)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Post("/api/k8s-scenarios/clusters", h.RegisterK8sCluster)
		r.With(auth.RequirePermission(auth.CanViewK8sDiscovery)).Get("/api/k8s-scenarios/clusters/{id}/namespaces", h.ListK8sClusterNamespaces)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Post("/api/k8s-scenarios/clusters/{id}/verify", h.VerifyK8sCluster)
		// Safe checks: read-only SubjectAccessReview against a registered cluster. Requestable by analysts and admins.
		r.With(auth.RequirePermission(auth.CanRequestK8sScenario)).Post("/api/k8s-scenarios/safe-checks/run", h.RunK8sSafeCheck)
		r.With(auth.RequirePermission(auth.CanRequestK8sScenario)).Post("/api/k8s-scenarios/admission-checks/run", h.RunK8sAdmissionCheck)
		// Lab-profile network checks create probe pods: execute permission only, and lab-class clusters only.
		r.With(auth.RequirePermission(auth.CanExecuteK8sScenario)).Post("/api/k8s-scenarios/network-checks/run", h.RunK8sNetworkCheck)
		r.With(auth.RequirePermission(auth.CanRequestK8sScenario)).Post("/api/k8s-scenarios/runs", h.CreateK8sRun)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Post("/api/k8s-scenarios/authorizations", h.CreateK8sAuthorization)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Get("/api/k8s-scenarios/authorizations", h.ListK8sAuthorizations)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Get("/api/k8s-scenarios/authorizations/{id}", h.GetK8sAuthorization)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Post("/api/k8s-scenarios/authorizations/{id}/revoke", h.RevokeK8sAuthorization)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Get("/api/k8s-scenarios/controlled-switch", h.GetK8sControlledSwitch)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Post("/api/k8s-scenarios/controlled-switch", h.SetK8sControlledSwitch)
		r.With(auth.RequirePermission(auth.CanExecuteK8sScenario)).Post("/api/k8s-scenarios/runs/{id}/cancel", h.CancelK8sRun)
		r.With(auth.RequirePermission(auth.CanApproveK8sScenario)).Post("/api/k8s-scenarios/runs/{id}/approve", h.ApproveK8sRun)
		r.With(auth.RequirePermission(auth.CanExecuteK8sScenario)).Post("/api/k8s-scenarios/runs/{id}/execute", h.ExecuteK8sRun)
		// Read-only Kubernetes analysis: discovery and configured-permission checks. It writes nothing to the cluster.
		r.With(auth.RequirePermission(auth.CanViewK8sDiscovery)).Get("/api/k8s-discovery/analysis", h.GetK8sAnalysis)
		r.With(auth.RequirePermission(auth.CanInjectExerciseEvidence)).Post("/api/exercises/executions/{id}/evidence", h.InjectEvidence)

		// Exercise — read access for all authenticated roles.
		r.Get("/api/exercises/plans", h.ListExercisePlans)
		r.Get("/api/exercises/plans/{id}", h.GetExercisePlan)
		r.Get("/api/exercises/templates", h.ListExerciseTemplates)
		r.Get("/api/exercises/templates/{id}", h.GetExerciseTemplate)
		r.Get("/api/exercises/executions", h.ListExerciseExecutions)
		r.Get("/api/exercises/executions/{id}", h.GetExerciseExecution)
		r.Get("/api/exercises/executions/{id}/evidence", h.GetExerciseEvidence)
		r.Get("/api/exercises/executions/{id}/evidence/verify", h.VerifyExerciseChain)
		r.Get("/api/exercises/executions/{id}/events", h.GetExerciseEvents)
		r.Get("/api/exercises/executions/{id}/phishing-runs", h.ListExecutionPhishingRuns)
		r.Get("/api/exercises/executions/{id}/report.json", h.GetExerciseReportJSON)
		r.Get("/api/exercises/executions/{id}/report.html", h.GetExerciseReportHTML)
		r.Get("/api/exercises/executions/{id}/report.pdf", h.GetExerciseReportPDF)
		r.Get("/api/exercises/executions/{id}/report.csv", h.GetExerciseReportCSV)
		r.With(auth.RequirePermission(auth.CanLaunchExerciseExecution)).Post("/api/exercises/executions", h.CreateExerciseExecution)

		// Any authenticated user — self-service password change
		r.Post("/api/auth/change-password", h.ChangePassword)

		// Full report + audit pack — Viewer+ role
		r.Get("/api/report/full/html", h.GetFullReportHTML)
		r.Get("/api/report/full/pdf", h.GetFullReportPDF)
		r.Get("/api/report/full/csv", h.GetFullReportCSV)
		r.Get("/api/report/full/json", h.GetFullReportJSON)
		r.Get("/api/report/audit-pack", h.GetAuditPack)
		r.Get("/api/report/board", h.GetBoardOnePager)
		r.Get("/api/report/navigator", h.GetNavigatorLayer)
		r.Post("/api/report/verify", h.VerifyAuditPack)
		r.Get("/api/report/branding", h.GetReportBranding)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Put("/api/report/branding", h.UpdateReportBranding)
		// Estimated annual loss inputs (REQ-052). Reads are any signed-in user, as for the board figure; writes are admin only.
		r.Get("/api/risk/inputs", h.GetRiskInputs)
		r.Get("/api/risk/inputs/{technique}/history", h.GetRiskInputHistory)
		r.With(auth.RequirePermission(auth.CanManageRiskInputs)).Put("/api/risk/currency", h.SetRiskCurrency)
		r.With(auth.RequirePermission(auth.CanManageRiskInputs)).Put("/api/risk/inputs/{technique}", h.PutRiskInput)
		r.With(auth.RequirePermission(auth.CanManageRiskInputs)).Delete("/api/risk/inputs/{technique}", h.DeleteRiskInput)
		// Scheduled + emailed reports (admin-managed via CanUpdateConnectorConfig).
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Get("/api/report/schedules", h.ListReportSchedules)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Post("/api/report/schedules", h.CreateReportSchedule)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Put("/api/report/schedules/{id}", h.UpdateReportSchedule)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Delete("/api/report/schedules/{id}", h.DeleteReportSchedule)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Post("/api/report/schedules/{id}/run", h.RunReportScheduleNow)

		// Compliance — Viewer+ role
		r.Get("/api/compliance/frameworks", h.ListComplianceFrameworks)
		r.Get("/api/compliance/report", h.GetComplianceReport)
		r.Get("/api/compliance/scores", h.GetComplianceDashboardScores)

		// Detection Validation SP2 — manual verification queue + evidence store.
		// Reads are Viewer+; writes are gated on fine-grained permissions so a
		// large SOC can separate verifier, reviewer and evidence-deletion rights.
		r.Get("/api/me/permissions", h.GetMyPermissions)
		r.Get("/api/me", h.GetMe)
		r.Get("/api/scenarios/runs/{runId}/verifications", h.ListRunVerifications)
		r.Get("/api/scenarios/runs/{runId}/detection-gaps", h.GetRunDetectionGaps)
		r.Get("/api/scenarios/runs/{runId}/detection-gaps/export", h.ExportRunDetectionGaps)
		r.Get("/api/scenarios/runs/{runId}/detection-gaps/deployments", h.ListRuleDeployments)
		r.With(auth.RequirePermission(auth.CanVerify)).Post("/api/scenarios/runs/{runId}/detection-gaps/deployments", h.CreateRuleDeployment)
		r.With(auth.RequirePermission(auth.CanVerify)).Post("/api/scenarios/runs/{runId}/detection-gaps/deployments/{deploymentId}/retest", h.LinkDeploymentRetest)
		r.Get("/api/scenarios/runs/{runId}/verifications/{expectationId}/history", h.GetVerificationHistory)
		r.Get("/api/verifications/{id}/evidence", h.ListVerificationEvidence)
		r.Get("/api/evidence/{id}/download", h.DownloadEvidence)
		r.With(auth.RequirePermission(auth.CanVerify)).Post("/api/verifications", h.CreateVerification)
		r.With(auth.RequirePermission(auth.CanUploadEvidence)).Post("/api/verifications/{id}/evidence", h.UploadVerificationEvidence)
		r.With(auth.RequirePermission(auth.CanDeleteEvidence)).Delete("/api/evidence/{id}", h.DeleteEvidence)

		// CVE↔ATT&CK Relationship Store — evidence-backed, confidence-scored
		// technique-CVE relationships. Reads are Viewer+; curation and review are
		// gated on separate permissions so confidence promotion/demotion isn't
		// self-service for the same analyst who proposed it.
		r.Get("/api/techniques/{id}/relationships", h.ListTechniqueRelationships)
		r.Get("/api/relationships/{id}", h.GetRelationship)
		r.Get("/api/relationships/{id}/evidence", h.ListRelationshipEvidence)
		r.With(auth.RequirePermission(auth.CanDecideAdvisoryRelevance)).Post("/api/advisories/{id}/decision", h.DecideAdvisory)
		r.With(auth.RequirePermission(auth.CanDecideAdvisoryRelevance)).Post("/api/advisories/{id}/reverse", h.ReverseAdvisoryDecision)
		r.With(auth.RequirePermission(auth.CanCurateThreatIntel)).Post("/api/relationships", h.CreateRelationship)
		r.With(auth.RequirePermission(auth.CanCurateThreatIntel)).Put("/api/relationships/{id}", h.UpdateRelationship)
		r.With(auth.RequirePermission(auth.CanCurateThreatIntel)).Post("/api/relationships/{id}/evidence", h.AddRelationshipEvidence)
		r.With(auth.RequirePermission(auth.CanCurateThreatIntel)).Delete("/api/relationship-evidence/{id}", h.DeleteRelationshipEvidence)
		r.With(auth.RequirePermission(auth.CanReviewThreatIntel)).Post("/api/relationships/{id}/review", h.ReviewRelationship)
		r.With(auth.RequirePermission(auth.CanReviewThreatIntel)).Post("/api/relationships/{id}/status", h.SetRelationshipStatus)

		// SSO (OIDC) config — tenant-scoped CRUD. See
		// docs/superpowers/specs/2026-07-19-phase7-sso-oidc-design.md.
		r.With(auth.RequirePermission(auth.CanViewSSOConfig)).Get("/api/sso/config", h.GetSSOConfig)
		r.With(auth.RequirePermission(auth.CanManageSSOConfig)).Post("/api/sso/config", h.CreateSSOConfig)
		r.With(auth.RequirePermission(auth.CanManageSSOConfig)).Put("/api/sso/config/{id}", h.UpdateSSOConfig)
		r.With(auth.RequirePermission(auth.CanManageSSOConfig)).Delete("/api/sso/config/{id}", h.DeleteSSOConfig)
		r.With(auth.RequirePermission(auth.CanManageSSOConfig)).Post("/api/sso/config/{id}/test", h.TestSSOConfig)

		// SCIM provisioning config — tenant-scoped CRUD. See
		// docs/superpowers/specs/2026-07-19-phase7-scim-provisioning-design.md.
		r.With(auth.RequirePermission(auth.CanViewSCIMConfig)).Get("/api/scim/config", h.GetSCIMConfig)
		r.With(auth.RequirePermission(auth.CanManageSCIMConfig)).Post("/api/scim/config", h.CreateSCIMConfig)
		r.With(auth.RequirePermission(auth.CanManageSCIMConfig)).Put("/api/scim/config/{id}", h.UpdateSCIMConfig)
		r.With(auth.RequirePermission(auth.CanManageSCIMConfig)).Post("/api/scim/config/{id}/rotate", h.RotateSCIMConfig)
		r.With(auth.RequirePermission(auth.CanManageSCIMConfig)).Delete("/api/scim/config/{id}", h.DeleteSCIMConfig)

		// Admin only — config + user management + connector. Gated per-route
		// since the 2026-07-18 RBAC permission expansion (see
		// docs/superpowers/specs/2026-07-18-phase7-rbac-permission-expansion-design.md).
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Put("/api/agents/{agentId}/state", h.SetAgentState)
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Put("/api/agents/{agentId}/tray-icon", h.SetAgentTrayIcon)
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Put("/api/fleet/tray-icon", h.SetFleetTrayIcon)
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Put("/api/fleet/min-agent-version", h.SetFleetMinAgentVersion)
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Put("/api/fleet/response-timing-sla", h.SetFleetResponseTimingSLA)
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Post("/api/agent-binaries/revocations", h.RevokeAgentBinary)
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Delete("/api/agent-binaries/revocations/{sha256}", h.UnrevokeAgentBinary)
		r.With(auth.RequirePermission(auth.CanSetAgentState)).Delete("/api/fleet/min-agent-version", h.ResetFleetMinAgentVersion)
		r.With(auth.RequirePermission(auth.CanStopAgent)).Post("/api/agents/{agentId}/stop", h.StopAgent)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/agents/{agentId}/remove", h.RemoveAgent)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/agents/{agentId}/uninstall", h.UninstallAgent)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/agents/{agentId}/allow-reinstall", h.AllowAgentReinstall)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/agents/{agentId}/revoke", h.RevokeAgent)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/enrollment-tokens", h.CreateEnrollmentToken)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/enrollment-tokens/bulk", h.BulkCreateEnrollmentTokens)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/ca-rotation/distribute", h.DistributeCARoot)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Get("/api/ca-rotation/status", h.CARotationStatus)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Get("/api/enrollment-tokens", h.ListEnrollmentTokens)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Delete("/api/enrollment-tokens/{id}", h.RevokeEnrollmentToken)
		r.With(auth.RequirePermission(auth.CanRemoveAgent)).Post("/api/agents/{agentId}/reinstate", h.ReinstateAgent)
		r.With(auth.RequirePermission(auth.CanViewAgentGroups)).Get("/api/agent-groups", h.GetAgentGroups)
		r.With(auth.RequirePermission(auth.CanManageAgentGroups)).Post("/api/agent-groups", h.CreateAgentGroup)
		r.With(auth.RequirePermission(auth.CanManageAgentGroups)).Patch("/api/agent-groups/{id}", h.UpdateAgentGroup)
		r.With(auth.RequirePermission(auth.CanManageAgentGroups)).Delete("/api/agent-groups/{id}", h.DeleteAgentGroup)
		r.With(auth.RequirePermission(auth.CanManageAgentGroups)).Patch("/api/agents/{agentId}/group", h.SetAgentGroup)
		r.With(auth.RequirePermission(auth.CanViewLicense)).Get("/api/license", h.GetLicenseInfo)
		r.With(auth.RequirePermission(auth.CanViewConnectionConfig)).Get("/api/config/connection", h.GetConnectionConfig)
		r.With(auth.RequirePermission(auth.CanViewConnectionConfig)).Get("/api/config/deployment-config", h.GetDeploymentConfig)
		r.With(auth.RequirePermission(auth.CanListUsers)).Get("/api/users", h.ListUsers)
		r.With(auth.RequirePermission(auth.CanCreateUser)).Post("/api/users", h.CreateUser)
		r.With(auth.RequirePermission(auth.CanUpdateUser)).Put("/api/users/{id}", h.UpdateUser)
		r.With(auth.RequirePermission(auth.CanDeleteUser)).Delete("/api/users/{id}", h.DeleteUser)
		r.With(auth.RequirePermission(auth.CanResetUserPassword)).Post("/api/users/{id}/reset-password", h.ResetPassword)

		// Caldera engine status
		r.With(auth.RequirePermission(auth.CanViewCalderaStatus)).Get("/api/caldera/status", h.GetCalderaStatus)

		// Threat-intel connector
		r.With(auth.RequirePermission(auth.CanViewConnectorStatus)).Get("/api/connector/status", h.GetConnectorStatus)
		r.With(auth.RequirePermission(auth.CanViewConnectorStatus)).Get("/api/connector/generation-attempts", h.GetGenerationAttempts)
		r.With(auth.RequirePermission(auth.CanSyncConnector)).Post("/api/connector/sync", h.TriggerConnectorSync)
		r.With(auth.RequirePermission(auth.CanManageExecutionPolicy)).Get("/api/execution-policy/default", h.GetExecutionPolicyDefault)
		r.With(auth.RequirePermission(auth.CanManageExecutionPolicy)).Put("/api/execution-policy/default", h.PutExecutionPolicyDefault)
		r.With(auth.RequirePermission(auth.CanViewConnectorStatus)).Get("/api/threat-intel/{connector}/config", h.GetThreatIntelConfig)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Put("/api/threat-intel/{connector}/config", h.PutThreatIntelConfig)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Post("/api/threat-intel/{connector}/config/test", h.TestThreatIntelConfig)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Delete("/api/threat-intel/{connector}/config", h.DeleteThreatIntelConfig)

		// Generic TAXII 2.1 connector (FS-ISAC, HC-ISAC, Auto-ISAC, or any TAXII 2.1 server) — multi-instance CRUD
		r.With(auth.RequirePermission(auth.CanViewConnectorStatus)).Get("/api/taxii/connectors", h.ListTAXIIConnectors)
		r.With(auth.RequirePermission(auth.CanViewConnectorStatus)).Get("/api/taxii/connectors/{id}", h.GetTAXIIConnector)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Post("/api/taxii/connectors", h.CreateTAXIIConnector)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Put("/api/taxii/connectors/{id}", h.UpdateTAXIIConnector)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Delete("/api/taxii/connectors/{id}", h.DeleteTAXIIConnector)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Post("/api/taxii/connectors/test", h.TestTAXIIConnector)
		r.With(auth.RequirePermission(auth.CanUpdateConnectorConfig)).Post("/api/taxii/connectors/{id}/sync", h.SyncTAXIIConnector)

		// Attack-path schedule config — enables periodic fleet collection.
		r.With(auth.RequirePermission(auth.CanSetAttackPathSchedule)).Post("/api/attackpath/schedule", h.SetAttackPathSchedule)

		// ART content: status + content-pack reseed (no image rebuild)
		r.With(auth.RequirePermission(auth.CanViewARTContentStatus)).Get("/api/art/content/status", h.GetARTContentStatus)
		r.With(auth.RequirePermission(auth.CanReseedARTContent)).Post("/api/art/content/reseed", h.ReseedART)

		// Filesystem integrity — tamper event log + acknowledgement
		r.With(auth.RequirePermission(auth.CanViewTamperEvents)).Get("/api/tamper-events", h.GetTamperEvents)
		r.With(auth.RequirePermission(auth.CanAcknowledgeTamperEvent)).Post("/api/tamper-events/{id}/acknowledge", h.AcknowledgeTamperEvent)
		r.With(auth.RequirePermission(auth.CanAcknowledgeAllTamperEvents)).Post("/api/tamper-events/acknowledge-all", h.AcknowledgeAllTamperEvents)

		// Audit log — append-only record of all operator actions
		r.With(auth.RequirePermission(auth.CanViewAuditLogs)).Get("/api/audit-logs", h.GetAuditLogs)
		r.With(auth.RequirePermission(auth.CanViewAuditLogs)).Get("/api/audit-logs/retention", h.GetAuditRetention)

		// Ticketing — ITSM connector management (admin only)
		r.With(auth.RequirePermission(auth.CanListTicketingConfigs)).Get("/api/ticketing/configs", h.ListTicketingConfigs)
		r.With(auth.RequirePermission(auth.CanCreateTicketingConfig)).Post("/api/ticketing/configs", h.CreateTicketingConfig)
		r.With(auth.RequirePermission(auth.CanUpdateTicketingConfig)).Put("/api/ticketing/configs/{id}", h.UpdateTicketingConfig)
		r.With(auth.RequirePermission(auth.CanDeleteTicketingConfig)).Delete("/api/ticketing/configs/{id}", h.DeleteTicketingConfig)
		r.With(auth.RequirePermission(auth.CanTestTicketingConfig)).Post("/api/ticketing/configs/{id}/test", h.TestTicketingConfig)
		r.With(auth.RequirePermission(auth.CanProbeTicketingConfig)).Post("/api/ticketing/probe", h.ProbeTicketingConfig)
		r.With(auth.RequirePermission(auth.CanProbeTicketingProjects)).Post("/api/ticketing/probe/projects", h.ProbeListProjects)
		r.With(auth.RequirePermission(auth.CanSyncTicketing)).Post("/api/ticketing/sync", h.TriggerTicketingSync)

		// Payload family management — write/delete restricted to Admin
		r.With(auth.RequirePermission(auth.CanCreatePayloadFamily)).Post("/api/payload-families", h.CreatePayloadFamily)
		r.With(auth.RequirePermission(auth.CanDeletePayloadFamily)).Delete("/api/payload-families/{id}", h.DeletePayloadFamily)

		// SIEM Correlation — connector management (Admin only)
		r.With(auth.RequirePermission(auth.CanListSIEMConfigs)).Get("/api/siem/configs", h.ListSIEMConfigs)
		r.With(auth.RequirePermission(auth.CanCreateSIEMConfig)).Post("/api/siem/configs", h.CreateSIEMConfig)
		r.With(auth.RequirePermission(auth.CanUpdateSIEMConfig)).Put("/api/siem/configs/{id}", h.UpdateSIEMConfig)
		r.With(auth.RequirePermission(auth.CanDeleteSIEMConfig)).Delete("/api/siem/configs/{id}", h.DeleteSIEMConfig)
		r.With(auth.RequirePermission(auth.CanTestSIEMConfig)).Post("/api/siem/configs/{id}/test", h.TestSIEMConfig)

		// Detection Verification — connector management (Admin only)
		r.With(auth.RequirePermission(auth.CanListDetectionConnectors)).Get("/api/detectverify/configs", h.ListDetectionConnectors)
		r.With(auth.RequirePermission(auth.CanCreateDetectionConnector)).Post("/api/detectverify/configs", h.CreateDetectionConnector)
		r.With(auth.RequirePermission(auth.CanUpdateDetectionConnector)).Put("/api/detectverify/configs/{id}", h.UpdateDetectionConnector)
		r.With(auth.RequirePermission(auth.CanDeleteDetectionConnector)).Delete("/api/detectverify/configs/{id}", h.DeleteDetectionConnector)
		r.With(auth.RequirePermission(auth.CanTestDetectionConnector)).Post("/api/detectverify/configs/{id}/test", h.TestDetectionConnector)

		// Database security simulation — target registry, DB client mode switch,
		// stored runs. Reads are Analyst+Admin; registering/deleting targets, the
		// read-only identity check and the client-mode switch are Admin only. The
		// /api/dbsim* prefixes are licence-gated in product_gate.go.
		r.With(auth.RequirePermission(auth.CanViewDBSim)).Get("/api/dbsim/settings", h.GetDBSimSettings)
		r.With(auth.RequirePermission(auth.CanSetDBSimClientMode)).Put("/api/dbsim/settings/client-mode", h.SetDBSimClientMode)
		r.With(auth.RequirePermission(auth.CanViewDBSim)).Get("/api/dbsim-targets", h.ListDBSimTargets)
		r.With(auth.RequirePermission(auth.CanManageDBSimTargets)).Post("/api/dbsim-targets", h.RegisterDBSimTarget)
		r.With(auth.RequirePermission(auth.CanViewDBSim)).Get("/api/dbsim-targets/{id}", h.GetDBSimTarget)
		r.With(auth.RequirePermission(auth.CanManageDBSimTargets)).Delete("/api/dbsim-targets/{id}", h.DeleteDBSimTarget)
		r.With(auth.RequirePermission(auth.CanManageDBSimTargets)).Post("/api/dbsim-targets/{id}/identity-check", h.RunDBSimIdentityCheck)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/dbsim-targets/{id}/runs", h.StartDBSimRun)
		r.With(auth.RequirePermission(auth.CanViewDBSim)).Get("/api/dbsim-runs", h.ListDBSimRuns)
		r.With(auth.RequirePermission(auth.CanViewDBSim)).Get("/api/dbsim-runs/{id}", h.GetDBSimRun)
		r.With(auth.RequirePermission(auth.CanViewDBSim)).Get("/api/dbsim-runs/{id}/report", h.GetDBSimRunReport)
		r.With(auth.RequirePermission(auth.CanViewDBSim)).Get("/api/dbsim-summary", h.GetDBSimSummary)
		registerDBSimRunRoutes(r, h)

		// EPP Response Actions — connector management (Admin only)
		r.With(auth.RequirePermission(auth.CanListResponseConnectors)).Get("/api/actions/configs", h.ListResponseConnectors)
		r.With(auth.RequirePermission(auth.CanCreateResponseConnector)).Post("/api/actions/configs", h.CreateResponseConnector)
		r.With(auth.RequirePermission(auth.CanUpdateResponseConnector)).Put("/api/actions/configs/{id}", h.UpdateResponseConnector)
		r.With(auth.RequirePermission(auth.CanDeleteResponseConnector)).Delete("/api/actions/configs/{id}", h.DeleteResponseConnector)
		r.With(auth.RequirePermission(auth.CanTestResponseConnector)).Post("/api/actions/configs/{id}/test", h.TestResponseConnector)

		// EPP Response Actions — execute + audit trail
		r.With(auth.RequirePermission(auth.CanExecuteResponseAction)).Post("/api/actions/run", h.ExecuteResponseAction)
		r.With(auth.RequirePermission(auth.CanViewResponseActions)).Get("/api/actions", h.ListResponseActions)

		// Endpoint Remediation Execution — execute is Analyst+Admin (Tier 2's
		// stricter Admin-only gate is checked dynamically inside the handler,
		// since it depends on the requested remediation's own tier).
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/agents/{agentId}/remediations", h.ExecuteRemediation)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/agents/{agentId}/remediations", h.ListAgentRemediations)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/remediation-requests/{requestId}", h.GetRemediation)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/remediation-requests/{requestId}/revalidations", h.GetRemediationRevalidations)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/agents/{agentId}/checks/{checkId}/drift", h.GetControlDrift)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/agents/{agentId}/drift-summary", h.GetAgentDriftSummary)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/agents/{agentId}/posture-findings", h.ListAgentPostureFindings)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/posture-findings/{id}", h.GetPostureFinding)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/sla/policies", h.ListSLAPolicies)
		r.With(auth.RequirePermission(auth.CanApproveRemediation)).Patch("/api/sla/policies/{severity}", h.UpdateSLAPolicy)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/sla/breaches", h.GetSLABreaches)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/sla/report", h.GetSLAReport)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/drift-reports/summary", h.GetFleetDriftReport)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/remediation-requests/{requestId}/cancel", h.CancelRemediation)
		r.With(auth.RequirePermission(auth.CanApproveRemediation)).Post("/api/remediation-requests/{requestId}/rollback", h.RollbackRemediation)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Post("/api/remediation-requests/{requestId}/verify-technique", h.VerifyTechnique)
		r.With(auth.RequirePermission(auth.CanRunScenario)).Get("/api/technique-verification-runs/{id}", h.GetTechniqueVerification)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/remediation-reports/summary", h.RemediationReportSummary)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/jobs/batch-remediation", h.CreateBatchRemediationJob)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/jobs", h.ListJobs)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/jobs/{jobId}", h.GetJob)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/jobs/{jobId}/cancel", h.CancelJob)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/job-schedules", h.CreateJobSchedule)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/job-schedules", h.ListJobSchedules)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/job-schedules/{scheduleId}/cancel", h.CancelJobSchedule)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/scheduled-assessments", h.CreateScheduledAssessment)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/scheduled-assessments", h.ListScheduledAssessments)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Put("/api/scheduled-assessments/{id}", h.UpdateScheduledAssessment)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/scheduled-assessments/{id}/cancel", h.CancelScheduledAssessment)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/scheduled-blackouts", h.ListScheduledBlackouts)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/scheduled-blackouts", h.CreateScheduledBlackout)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Delete("/api/scheduled-blackouts/{id}", h.DeleteScheduledBlackout)
		r.With(auth.RequirePermission(auth.CanApproveRemediation)).Post("/api/agents/{agentId}/maintenance-freezes", h.CreateAgentFreeze)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/agents/{agentId}/maintenance-freezes", h.ListAgentFreezes)
		r.With(auth.RequirePermission(auth.CanApproveRemediation)).Delete("/api/maintenance-freezes/{freezeId}", h.DeleteAgentFreeze)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/notifications", h.GetNotifications)
		r.With(auth.RequirePermission(auth.CanApproveRemediation)).Post("/api/notification-webhooks", h.CreateNotificationWebhook)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/notification-webhooks", h.ListNotificationWebhooks)
		r.With(auth.RequirePermission(auth.CanApproveRemediation)).Delete("/api/notification-webhooks/{id}", h.DeleteNotificationWebhook)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/job-targets/{targetId}/assign", h.AssignJobTarget)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/job-targets", h.GetJobTargetsByOwner)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/initiatives", h.CreateInitiative)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/initiatives", h.ListInitiatives)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Get("/api/initiatives/{initiativeId}", h.GetInitiative)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/initiatives/{initiativeId}/close", h.CloseInitiative)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Post("/api/initiatives/{initiativeId}/archive", h.ArchiveInitiative)
		r.With(auth.RequirePermission(auth.CanApproveRemediation)).Delete("/api/initiatives/{initiativeId}", h.DeleteInitiative)
		r.With(auth.RequirePermission(auth.CanExecuteRemediation)).Patch("/api/jobs/{jobId}/initiative", h.SetJobInitiative)

		// OpenAEV Connector — config + sync + air-gapped import (Admin only)
		r.With(auth.RequirePermission(auth.CanViewOpenAEVConfig)).Get("/api/openaev/config", h.GetOpenAEVConfig)
		r.With(auth.RequirePermission(auth.CanUpdateOpenAEVConfig)).Put("/api/openaev/config", h.PutOpenAEVConfig)
		r.With(auth.RequirePermission(auth.CanUpdateOpenAEVConfig)).Delete("/api/openaev/config", h.DeleteOpenAEVConfig)
		r.With(auth.RequirePermission(auth.CanTestOpenAEVConfig)).Post("/api/openaev/config/test", h.TestOpenAEVConfig)
		r.With(auth.RequirePermission(auth.CanSyncOpenAEV)).Post("/api/openaev/sync", h.SyncOpenAEV)
		r.With(auth.RequirePermission(auth.CanImportOpenAEVBundle)).Post("/api/openaev/import", h.ImportOpenAEVBundle)
		r.With(auth.RequirePermission(auth.CanCreateExercisePlanFromOpenAEV)).Post("/api/openaev/scenarios/{id}/create-plan", h.CreateExercisePlanFromOpenAEV)

		// Exercise plan authoring — Admin only
		r.With(auth.RequirePermission(auth.CanCreateExercisePlan)).Post("/api/exercises/plans", h.CreateExercisePlan)
		r.With(auth.RequirePermission(auth.CanValidateExercisePlan)).Post("/api/exercises/plans/validate", h.ValidateExercisePlan)
		r.With(auth.RequirePermission(auth.CanUpdateExercisePlan)).Put("/api/exercises/plans/{id}", h.UpdateExercisePlan)
		r.With(auth.RequirePermission(auth.CanDeleteExercisePlan)).Delete("/api/exercises/plans/{id}", h.DeleteExercisePlan)

		// Exercise templates — Admin only for write, all authenticated for read
		r.With(auth.RequirePermission(auth.CanCreateExerciseTemplate)).Post("/api/exercises/templates", h.CreateExerciseTemplate)
		r.With(auth.RequirePermission(auth.CanInstantiateExerciseTemplate)).Post("/api/exercises/templates/{id}/instantiate", h.InstantiateExerciseTemplate)

		// Platform-admin only — Phase 7 Multi-Tenancy. Orthogonal to the role
		// tiers above: platform-admin is "which tenant, or none," not "what
		// permission level."
		r.Group(func(r chi.Router) {
			r.Use(auth.RequirePlatformAdmin())
			r.Post("/api/tenants", h.CreateTenant)
			r.Get("/api/tenants", h.ListTenants)
			r.Patch("/api/tenants/{id}", h.UpdateTenant)
		})
	})

	// Static files — serve the dashboard SPA from the embedded FS (tamper-proof).
	r.Handle("/*", staticHandler)

	return r
}
