package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/audspect/bas/config"
	"github.com/audspect/bas/internal/advisory"
	aleefstore "github.com/audspect/bas/internal/aleef/store"
	"github.com/audspect/bas/internal/api"
	apibasjobs "github.com/audspect/bas/internal/apibas/jobs"
	"github.com/audspect/bas/internal/auth"
	"github.com/audspect/bas/internal/cigate"
	"github.com/audspect/bas/internal/cmdsigning"
	"github.com/audspect/bas/internal/compliance"
	"github.com/audspect/bas/internal/connector"
	"github.com/audspect/bas/internal/contentregistry"
	"github.com/audspect/bas/internal/controlhealth"
	"github.com/audspect/bas/internal/correlation"
	"github.com/audspect/bas/internal/db"
	"github.com/audspect/bas/internal/detect"
	"github.com/audspect/bas/internal/dnssink"
	"github.com/audspect/bas/internal/emailgwefficacy"
	"github.com/audspect/bas/internal/emailgwrun"
	"github.com/audspect/bas/internal/emsweep"
	"github.com/audspect/bas/internal/endpointrisk"
	"github.com/audspect/bas/internal/evidence"
	"github.com/audspect/bas/internal/exercise"
	exercisetracker "github.com/audspect/bas/internal/exercise/tracker"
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
	"github.com/audspect/bas/internal/openaev"
	"github.com/audspect/bas/internal/pki"
	"github.com/audspect/bas/internal/relationships"
	"github.com/audspect/bas/internal/remediation"
	"github.com/audspect/bas/internal/reporting"
	"github.com/audspect/bas/internal/rulelib"
	"github.com/audspect/bas/internal/scenario"
	"github.com/audspect/bas/internal/search"
	"github.com/audspect/bas/internal/secretstore"
	"github.com/audspect/bas/internal/segprobe"
	"github.com/audspect/bas/internal/segprobe/runstore"
	"github.com/audspect/bas/internal/sftpsink"
	"github.com/audspect/bas/internal/smtpsink"
	"github.com/audspect/bas/internal/taxii"
	"github.com/audspect/bas/internal/tcv"
	"github.com/audspect/bas/internal/threatidentity"
	"github.com/audspect/bas/internal/threatpriority"
	"github.com/audspect/bas/internal/ticketing"
	"github.com/audspect/bas/internal/validationlab"
	"github.com/audspect/bas/internal/vendors/defender"
	"github.com/audspect/bas/internal/verification"
	"github.com/audspect/bas/internal/verifysync"
	"github.com/audspect/bas/internal/vexsweep"
	"github.com/audspect/bas/internal/ws"
)

// Version is the running build's version, baked in at build time via
// packaging/build.sh's `-X main.Version=${VERSION}` ldflag (VERSION is
// derived from the nearest git tag). Left at "dev" for local/unpackaged
// builds. Propagated to internal/api.Version in main() so /ready can
// report it to the frontend.
var Version = "dev"

// runHealthcheck is invoked as `orchestrator --healthcheck` by Docker's
// container HEALTHCHECK (packaging/compose/docker-compose.yml). Probes the
// enrollment listener (:9444), not the mTLS listener (:9443) -- 9443
// requires a client certificate, which this in-process self-check has no
// way to present, so a probe against it would always report unhealthy
// regardless of real app health. GET /health on 9444 is unauthenticated by
// design (api.MountEnrollment). The image is gcr.io/distroless/
// static-debian12 -- no shell, no wget/curl -- so this must be the binary
// checking itself in-process via an argv flag (array-form CMD, no shell
// involved). Reads HTTP_PORT_ENROLL directly rather than going through
// config.Load(), since that requires DATABASE_URL/JWT_SECRET this
// short-lived self-check has no need for. Returns a process exit code (0 =
// healthy) -- that exit code is the only signal Docker's HEALTHCHECK reads.
func runHealthcheck() int {
	port := 9444
	if v := os.Getenv("HTTP_PORT_ENROLL"); v != "" {
		fmt.Sscanf(v, "%d", &port)
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			// The enrollment listener's server identity is the deployment
			// server certificate (see pki.ServerCertSource) --
			// this is a loopback liveness probe, not a security boundary,
			// so skipping verification here is correct, not a shortcut.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/health", port))
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// resolveDashboardTLSCert picks the certificate the dashboard listener
// presents: an operator-supplied one (cfg.DashboardTLSCertPath/KeyPath --
// install.sh's BAS_TLS/TLS_CERT/TLS_KEY option) when both are set, or
// fallback (the deployment CA's own certificate, same as the mTLS and
// enrollment listeners use) otherwise. Extracted as its own function --
// rather than left inline in main() -- specifically so this decision is
// unit-testable: BAS_TLS=false (fallback) is the default for every
// existing and new install, so its behavior needs direct test coverage,
// not just a read-through of main()'s startup sequence.
// splitServerSANs turns cfg.ServerSANs's comma-separated BAS_SERVER_SANS
// value into the slice pki.LoadOrGenerateCAWithSANs expects, trimming
// whitespace and dropping empty entries so a trailing comma or accidental
// double space in an operator's .env doesn't produce a spurious SAN.
func splitServerSANs(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// legacyListenerShouldStart is Step 4 of the B2 retirement procedure
// (docs/superpowers/specs/2026-09-30-b2-legacy-transport-retirement-design.md):
// an operator sets BAS_LEGACY_LISTENER_ENABLED=false after reviewing 30
// consecutive clean days' evidence from GET /api/agents/legacy-migration-status,
// then restarts -- this is the single check point that decides whether the
// legacy listener's goroutine ever calls legacySrv.ListenAndServe() at all.
// Extracted as its own function (rather than left inline) so it's directly
// unit-testable without needing a live listener or database.
func legacyListenerShouldStart(cfg config.Config) bool {
	return cfg.LegacyListenerEnabled
}

func resolveDashboardTLSCert(cfg config.Config, fallback tls.Certificate) (tls.Certificate, error) {
	if cfg.DashboardTLSCertPath == "" || cfg.DashboardTLSKeyPath == "" {
		return fallback, nil
	}
	return tls.LoadX509KeyPair(cfg.DashboardTLSCertPath, cfg.DashboardTLSKeyPath)
}

// checkCANotSilentlyRotated is the fail-closed safety check: a CA
// generated fresh (caKeyExistedBefore == false) with existing valid
// agent_certificates rows means an existing deployment's CA was lost, not
// that this is a genuine fresh install -- refuse to start rather than
// silently locking out the whole fleet. BAS_CONFIRM_NEW_CA=true is the
// explicit escape hatch for an intentional CA rotation/reset.
func checkCANotSilentlyRotated(ctx context.Context, pool *pgxpool.Pool, caKeyExistedBefore bool) error {
	if caKeyExistedBefore {
		return nil // normal restart, nothing was regenerated
	}
	var hasExistingCerts bool
	err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM agent_certificates
			 WHERE revoked = false AND expires_at > NOW()
		)`).Scan(&hasExistingCerts)
	if err != nil {
		return fmt.Errorf("check for existing agent_certificates: %w", err)
	}
	if !hasExistingCerts {
		return nil // genuine fresh install, nothing to protect
	}
	if os.Getenv("BAS_CONFIRM_NEW_CA") == "true" {
		log.Println("[!] WARNING: generating a new deployment CA despite existing agent certificates -- BAS_CONFIRM_NEW_CA=true set, proceeding. Every already-enrolled agent will need to re-bootstrap.")
		return nil
	}
	return fmt.Errorf("a new deployment CA was just generated (no existing CA found at PKI_DIR), but agent_certificates already has valid, non-revoked entries -- this looks like CA loss on an EXISTING deployment, not a fresh install, and would silently lock out the entire enrolled fleet. If this is a genuine fresh install with stale leftover database rows, or an intentional CA rotation, set BAS_CONFIRM_NEW_CA=true and restart")
}

// exerciseTickInterval is the exercise scheduler poll interval. The stall
// alert derives its threshold from it, so the two must not drift apart.
const exerciseTickInterval = 5 * time.Second

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--healthcheck" {
		os.Exit(runHealthcheck())
	}

	if len(os.Args) > 1 && os.Args[1] == "ca-rotation" {
		dir := os.Getenv("PKI_DIR")
		if dir == "" {
			dir = "/etc/audspect/pki"
		}
		os.Exit(runCARotation(os.Args[2:], dir, os.Stdout, databaseRotationCheck(dir)))
	}

	log.SetFlags(log.LstdFlags | log.Lshortfile)
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	api.Version = Version

	cfgPath := "config.json"
	if len(os.Args) > 1 {
		cfgPath = os.Args[1]
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("[FATAL] config: %v", err)
	}
	// Resolves to cfg.ScenariosDir unchanged when it already exists (always
	// true in Docker/prod, where SCENARIOS_DIR is set explicitly). Falls back
	// to a sibling "../scenarios" for a bare `go run ./cmd/server` launched
	// from orchestrator/, where the default CWD-relative "scenarios" doesn't
	// exist. See resolveScenariosDir in static.go.
	cfg.ScenariosDir = resolveScenariosDir(cfg.ScenariosDir)

	// ── Cryptographic subsystem ───────────────────────────────────────────
	auth.SetIterations(cfg.PBKDF2Iterations)
	if err := auth.CryptoSelfTest(); err != nil {
		log.Fatalf("[FATAL] crypto self-test: %v", err)
	}

	// ── License Check ─────────────────────────────────────────────────────
	if err := license.Check(cfg.LicensePath); err != nil {
		log.Fatalf("[FATAL] %v", err)
	}
	if license.PublicKeyPEM == "KEYGEN_REQUIRED" {
		// Dev-mode bypass, mirroring Check()'s own condition above — no
		// bas.lic is expected to exist yet, so skip Get/Evaluate entirely
		// rather than fatal on a file that was never meant to be there.
		// Dev builds have no licence file, so they get the full product set, as before tiers existed.
		license.SetInitial(license.Info{State: license.StateValid, Tier: license.TierEnterprise})
	} else {
		lic, licErr := license.VerifiedRead(cfg.LicensePath)
		if licErr != nil {
			log.Fatalf("[FATAL] %v", licErr) // Check() just verified this file parses; only reachable on a race with file deletion
		}
		initialLicenseInfo, licErr := license.Evaluate(lic, time.Now().UTC())
		if licErr != nil {
			log.Fatalf("[FATAL] %v", licErr)
		}
		license.SetInitial(initialLicenseInfo)
		if msg := license.BuildMismatch(license.BuildTier(), lic.EffectiveTier()); msg != "" {
			log.Printf("[license] WARNING: %s", msg)
		}
		switch initialLicenseInfo.State {
		case license.StateLocked:
			log.Printf("[license] LOCKED — grace period expired on %s. Serving lockout-only mode.", initialLicenseInfo.LockoutAt.Format(time.RFC3339))
		case license.StateGrace:
			log.Printf("[license] WARNING: in grace period — %d day(s) remaining before lockout on %s", initialLicenseInfo.DaysRemaining, initialLicenseInfo.LockoutAt.Format(time.RFC3339))
		}
	}

	// ── Database: bootstrap connection (bas_user) ───────────────────────────
	// Schema DDL and bas_app provisioning run here, as the privileged
	// bootstrap/schema-owner role. Closed once that work is done -- the
	// application never holds this connection past startup. See
	// docs/superpowers/specs/2026-09-30-runtime-role-separation-design.md.
	adminCtx, adminCancel := context.WithTimeout(context.Background(), 30*time.Second)
	adminPool, err := db.Connect(adminCtx, cfg.DatabaseAdminURL)
	adminCancel()
	if err != nil {
		log.Fatalf("[FATAL] db admin connect: %v", err)
	}
	log.Println("[+] PostgreSQL (admin) connected")

	if err := db.EnsureSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] schema bootstrap: %v", err)
	}
	if err := db.EnsureContentSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] content schema bootstrap: %v", err)
	}
	if err := db.EnsureIOCSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] ioc schema bootstrap: %v", err)
	}
	if err := db.EnsureIOCEnrichmentSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] ioc enrichment schema bootstrap: %v", err)
	}
	if err := db.EnsureIngestSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] ingest schema bootstrap: %v", err)
	}
	if err := db.EnsureAgentGroupSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] agent group schema bootstrap: %v", err)
	}
	if err := db.EnsureAIAgentSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] ai agent schema: %v", err)
	}
	if err := db.EnsureAgentUninstallSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] agent uninstall schema bootstrap: %v", err)
	}
	if err := db.EnsureContentImportSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] content import schema bootstrap: %v", err)
	}
	if err := db.EnsureRecoverySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] recovery schema bootstrap: %v", err)
	}
	if err := db.EnsureExerciseSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] exercise schema: %v", err)
	}
	if err := db.EnsureK8sScenarioSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] k8s scenario schema: %v", err)
	}
	if err := db.EnsureK8sClusterSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] k8s cluster schema: %v", err)
	}
	if err := db.EnsureK8sAuthorizationSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] k8s authorization schema: %v", err)
	}
	if err := db.EnsureContentRegistrySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] content registry schema: %v", err)
	}
	if err := db.EnsureContentComponentsSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] content components schema: %v", err)
	}
	if err := db.EnsureThreatIdentitySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] threat identity schema: %v", err)
	}
	if err := db.EnsureEvidenceSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] evidence schema: %v", err)
	}
	if err := db.EnsureGenerationAttemptsSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] generation attempts schema: %v", err)
	}
	if err := db.EnsureTCVSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] TCV schema: %v", err)
	}
	if err := db.EnsureTCFPipelineEventsSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] TCF pipeline events schema: %v", err)
	}
	if err := db.EnsureAdvisorySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] advisory intake schema: %v", err)
	}
	if err := db.EnsureCloudRunSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] cloud run schema: %v", err)
	}
	if err := db.EnsureCloudCampaignSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] cloud campaign schema: %v", err)
	}
	if err := db.EnsureAPIBASRunSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] apibas run schema: %v", err)
	}
	if err := db.EnsureAPIBASJobSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] apibas job schema: %v", err)
	}
	if err := db.EnsureSegmentationSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] segmentation schema: %v", err)
	}
	if err := db.EnsureSecretStoreSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] secret store schema: %v", err)
	}
	// Validate the interim encryption key at boot. A missing or invalid key does not stop the server: plaintext credentials
	// still work, and any credential reference that cannot be resolved fails its own operation (secretstore.Resolve).
	if _, err := secretstore.LoadKeyFile(secretstore.DefaultKeyPath); err != nil {
		log.Printf("[secretstore] WARNING: encryption key not usable: %v; credential references cannot be resolved", err)
	} else {
		log.Printf("[secretstore] encryption key verified")
	}
	if err := aleefstore.EnsureSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] aleef schema: %v", err)
	}
	if err := db.EnsureEmailGWRunSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] email gw run schema: %v", err)
	}
	if err := db.EnsureKillChainSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] killchain schema: %v", err)
	}
	if err := db.EnsurePhishingRunSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] phishing run schema: %v", err)
	}
	if err := db.EnsureDBSimRunSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] dbsim run schema: %v", err)
	}
	if err := db.EnsureDBSimTargetSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] dbsim target schema: %v", err)
	}
	if err := db.EnsureDBSimJobSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] dbsim job schema: %v", err)
	}
	if err := db.EnsureEmailGWCampaignSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] email gw campaign schema: %v", err)
	}
	if err := db.EnsureEmailGWMetricsSnapshotSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] email gw metrics snapshot schema: %v", err)
	}
	if err := db.EnsureNetworkDiscoverySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] network discovery schema: %v", err)
	}
	if err := db.EnsureNetworkPolicySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] network policy schema: %v", err)
	}
	if err := db.EnsureNetworkTopologySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] network topology schema: %v", err)
	}
	if err := db.EnsureNetworkControlExpectationSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] network control expectation schema: %v", err)
	}
	if err := db.EnsureDNSSecurityCheckSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] DNS security check schema: %v", err)
	}
	if err := db.EnsureTransportSecurityCheckSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] transport security check schema: %v", err)
	}
	if err := db.EnsureCloudTopologySchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] cloud topology schema: %v", err)
	}
	if err := db.EnsureRemoteAccessImportSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] remote access import schema: %v", err)
	}
	if err := db.EnsureOTSafetyImportSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] ot safety schema: %v", err)
	}
	if err := db.EnsureZoneIsolationImportSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] zone isolation schema: %v", err)
	}
	if err := db.EnsureRegulatoryObligationSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] regulatory obligation schema: %v", err)
	}
	if err := db.EnsureTargetScopeImportSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] target scope schema: %v", err)
	}
	if err := db.EnsureEvidenceSnapshotSchema(context.Background(), adminPool); err != nil {
		log.Fatalf("[FATAL] evidence snapshot schema: %v", err)
	}
	log.Println("[+] Schema verified")

	// ── bas_app provisioning ─────────────────────────────────────────────
	// Idempotent every boot: creates bas_app if absent, syncs its password
	// from BAS_APP_DB_PASSWORD, and grants exactly the runtime DML it needs.
	// Must run after every schema call above, against every table those
	// calls just created.
	if err := db.EnsureAppRole(context.Background(), adminPool, cfg.AppDBPassword); err != nil {
		log.Fatalf("[FATAL] bas_app provisioning: %v", err)
	}
	adminPool.Close()
	log.Println("[+] bas_app provisioned")

	// ── Database: runtime connection (bas_app) ───────────────────────────
	// Every application code path from here on uses this pool -- the
	// bootstrap connection above is already closed.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	cancel()
	if err != nil {
		log.Fatalf("[FATAL] db connect: %v", err)
	}
	defer pool.Close()
	log.Println("[+] PostgreSQL (runtime) connected")

	if err := assertRuntimeIdentity(context.Background(), pool); err != nil {
		log.Fatalf("[FATAL] runtime identity check: %v", err)
	}

	// ── Seed ART content into Postgres (disk is the seed source, DB the runtime
	// source of truth). Idempotent — unchanged techniques are left untouched and
	// payload binaries stay on disk (only metadata is recorded).
	if tc, pc, sErr := scenario.SeedContent(context.Background(), pool,
		cfg.ARTDir, cfg.ARTPayloadDir, cfg.KEVFile, cfg.ARTContentVersion, false); sErr != nil {
		log.Printf("[!] ART content seed: %v", sErr)
	} else {
		log.Printf("[+] ART content seeded: %d techniques, %d payloads (version %q)", tc, pc, cfg.ARTContentVersion)
		// Surface which external binaries the loaded atomics reference but we don't
		// ship, so an operator knows exactly what to add/rename. Advisory only —
		// these tests skip cleanly at dispatch. Capped in the log to stay readable;
		// the full list is available via GET /api/art/content/status.
		if missing, mErr := scenario.MissingPayloads(context.Background(), pool); mErr != nil {
			log.Printf("[!] missing-payload lookup: %v", mErr)
		} else if n := len(missing); n > 0 {
			shown := missing
			suffix := ""
			if n > 15 {
				shown, suffix = missing[:15], " …"
			}
			log.Printf("[i] %d atomic payload(s) not present (tests will skip): %s%s",
				n, strings.Join(shown, ", "), suffix)
			log.Printf("    full list: GET /api/art/content/status (missingPayloads)")
		}
	}

	// EPSS enrichment — optional, seeded from FIRST EPSS CSV if provided.
	if n, sErr := scenario.SeedEPSS(context.Background(), pool, cfg.EPSSFile); sErr != nil {
		log.Printf("[!] EPSS seed: %v", sErr)
	} else if n > 0 {
		log.Printf("[+] EPSS scores seeded: %d CVE entries", n)
	}

	if err := api.SeedRecoveryPassphrase(context.Background(), pool, cfg.RecoveryPassphrase); err != nil {
		log.Printf("[!] recovery passphrase not stored: %v", err)
	}
	if err := ensureAdminUser(pool, cfg.AdminEmail, cfg.AdminPassword); err != nil {
		log.Printf("[!] admin sync: %v", err)
	}

	// ── Scenario Engine ───────────────────────────────────────────────────
	engine := scenario.NewEngine(cfg.ScenariosDir)
	// Every scenario lookup and listing goes through this gate, so the licensed tier decides what
	// the server can run, whichever route asked for it.
	engine.SetLicence(license.PermitsNow)
	contentRegistry := contentregistry.New(pool, integrity.CompiledVerifier{})
	if !(integrity.CompiledVerifier{}).SigningEnabled() {
		// Spec §6.3: make the dev-build trust downgrade impossible to miss.
		log.Printf("[!] DEV BUILD: unsigned vendor content is executable; production builds deny it")
	}
	engine.AttachRegistry(contentRegistry)
	scenarioLoadErr := engine.Load()
	// Captured now: later Loads (connector scheduler) reset the counter.
	bootIntakeFailures := engine.LastLoadIntakeFailures()
	if scenarioLoadErr != nil {
		log.Printf("[!] scenario load warning: %v", scenarioLoadErr)
	}
	log.Printf("[+] Loaded %d scenarios from %s", engine.Count(), cfg.ScenariosDir)

	// ── ART Store (DB-backed — seeded above; disk was only the seed source) ──
	// Payload binaries stay on disk; the store indexes their metadata/path from
	// Postgres and ships them to the agent at dispatch. Atomics whose payload is
	// absent are skipped cleanly. Techniques come pre-parsed from art_atomic_tests.
	payloadStore, psErr := scenario.NewPayloadStoreFromDB(context.Background(), pool)
	if psErr != nil {
		log.Printf("[!] payload store: %v — payload-backed atomics will be skipped", psErr)
		payloadStore = scenario.NewPayloadStore("") // empty store → clean skips
	}
	log.Printf("[+] ART payload store: %d binaries (from Postgres)", payloadStore.Count())
	var artStore *scenario.ARTStore
	if store, artErr := scenario.NewARTStoreFromDB(context.Background(), pool, payloadStore); artErr != nil {
		log.Printf("[!] ART store: %v — ART scenarios will be unavailable", artErr)
	} else {
		artStore = store
		log.Printf("[+] ART loaded: %d techniques (from Postgres)", artStore.Count())
	}

	// ── Caldera ability store (variant-testing base-command source) ─────────
	// Loaded once at startup like artStore above -- an empty store when
	// CALDERA_URL is unset or unreachable, never fatal (see NewCalderaStore).
	calderaStore := scenario.NewCalderaStore(cfg.CalderaURL, cfg.CalderaAPIKey)

	// ── Binary integrity manifest ─────────────────────────────────────────
	// LoadManifestVerified checks BINARIES.sha256.sig before parsing.
	// A tampered or unsigned manifest is fatal — never trust it silently.
	manifest, manifestErr := integrity.LoadManifestVerified("./agents/BINARIES.sha256")
	if manifestErr != nil {
		log.Fatalf("[FATAL] binary integrity manifest tampered or invalid: %v", manifestErr)
	}
	if manifest.Loaded() {
		log.Println("[+] Binary integrity manifest loaded and signature verified — agent hash verification enabled")
	} else {
		log.Println("[~] No binary manifest found — agent hash verification disabled")
	}

	// ── Compliance Mapper ─────────────────────────────────────────────────
	complianceMapper, cmErr := compliance.NewMapper()
	if cmErr != nil {
		log.Printf("[!] compliance mapper: %v — compliance reports unavailable", cmErr)
	} else {
		log.Printf("[+] Compliance mapper loaded (%d frameworks)", len(complianceMapper.Frameworks()))
	}

	// ── Control Health Mapper ───────────────────────────────────────────────
	controlHealthMapper, chErr := controlhealth.NewMapper()
	if chErr != nil {
		log.Printf("[!] control health mapper: %v — control health summary unavailable", chErr)
	} else {
		log.Printf("[+] Control health mapper loaded (%d categories)", len(controlHealthMapper.Categories()))
	}

	// ── Endpoint Risk Taxonomy (Security Config & Identity Posture) ───────
	endpointRiskTaxonomy, erErr := endpointrisk.NewTaxonomy()
	if erErr != nil {
		log.Printf("[!] endpoint risk taxonomy: %v — Security Configuration/Identity categories unavailable", erErr)
	} else {
		log.Printf("[+] Endpoint risk taxonomy loaded")
	}

	// ── Application Risk EOL/High-Risk Software Catalog ────────────────────
	eolCatalog, eolErr := endpointrisk.NewCatalog()
	if eolErr != nil {
		log.Printf("[!] EOL software catalog: %v — Application Risk category unavailable", eolErr)
	} else {
		log.Printf("[+] EOL software catalog loaded")
	}

	// ── Endpoint Remediation Catalog ────────────────────────────────────────
	remediationCatalog, remErr := remediation.NewCatalog()
	if remErr != nil {
		log.Printf("[!] remediation catalog: %v — one-click remediation unavailable", remErr)
	} else {
		log.Printf("[+] Remediation catalog loaded")
	}

	// ── Verification Store (Detection Validation SP2) ─────────────────────
	// Independent store for analyst/API attestations + evidence. Reporting
	// consumes it read-only; the API writes to it.
	verificationStore := verification.NewStore(pool)
	log.Println("[+] Verification store ready")

	// ── Automatic Verdict Persistence (Purple Team Phase A0) ───────────────
	// Automatic (on-host) verification results were never persisted to
	// verification_history — only manual/API attestations were. This poller
	// closes that gap so Store.CurrentForRun/History are complete for every
	// consumer, not just human-reviewed expectations.
	// Run-scoped content view (TCF Phase 1 §7): post-run verification and
	// reporting interpret each run against its pinned content version. Wired
	// before the poller starts so Tick never races the assignment.
	runContent := func(ctx context.Context, runID string) reporting.RunContentInfo {
		rr := contentRegistry.ForRun(ctx, runID, engine)
		return reporting.RunContentInfo{Resolver: rr, Status: string(rr.Content.Status), Label: rr.Content.Label(),
			Transient: rr.Content.Transient}
	}
	verifyJob := verifysync.NewJob(pool, verificationStore, engine).WithRunContent(runContent)
	verifySyncScheduler := exercise.NewPollScheduler(5 * time.Minute)
	verifySyncScheduler.Start(verifyJob.Tick)
	log.Println("[+] Automatic verdict persistence poller started")

	// ── CVE-ATT&CK Relationship Store ──────────────────────────────────────
	relationshipStore := relationships.NewStore(pool)
	log.Println("[+] Relationship store ready")

	// ── Detection Rule Library (SP2) ────────────────────────────────────────
	// Constructed once and shared: the API serves it directly (rulelib_handlers.go)
	// and the reporting engine consumes it read-only for Attack Path Detection
	// Coverage (SP3).
	rulesEngine := rulelib.NewEngine()
	log.Println("[+] Rule Library ready")

	// ── Reporting Engine ──────────────────────────────────────────────────
	// Report tamper-evidence (P0-2): stamp the build version into attestations
	// and derive the report-signing HMAC key from the JWT secret so signatures
	// work out of the box on every deployment (domain-separated from token
	// signing inside SetSigningSecret). Empty secret ⇒ digests only, no HMAC.
	reporting.ToolVersion = Version
	reporting.SetSigningSecret(cfg.JWTSecret)
	// White-label branding (optional): load the DB-configured product/org name,
	// accent color and logo into the report renderers. No-op (Audspect defaults)
	// when unconfigured. Editable live via PUT /api/report/branding.
	api.LoadReportBranding(context.Background(), pool)
	reportingEngine := reporting.NewEngine(pool).
		WithScenarios(engine).
		WithVerifications(verificationStore).
		WithRuleLibrary(rulesEngine).
		WithSectorRegion(cfg.ThreatIntelSectors, cfg.ThreatIntelRegions).
		WithRunContent(runContent)
	log.Println("[+] Reporting engine ready")

	// ── Ticketing Manager ─────────────────────────────────────────────────
	ticketingManager := ticketing.NewManager(pool)
	ticketingManager.Start(context.Background())
	log.Println("[+] Ticketing manager ready")

	// ── Threat-Intel Connector (layered: air-gapped bundle floor + live overlay) ─
	// threat_intel_config is now the authoritative source for MISP/OpenCTI/OTX
	// (DB-backed, UI-editable -- see docs/superpowers/specs/2026-08-10-threat-intel-connector-config-design.md).
	// SeedFromEnv migrates any already-set .env values into the DB exactly
	// once, on the first boot after this change ships, so an existing
	// deployment (e.g. one already running with MISP_URL/MISP_API_KEY set)
	// keeps working with zero manual action.
	if err := connector.SeedFromEnv(context.Background(), pool, connector.SeedConfig{
		MISPUrl: cfg.MISPUrl, MISPApiKey: cfg.MISPApiKey,
		OpenCTIUrl: cfg.OpenCTIUrl, OpenCTIApiKey: cfg.OpenCTIApiKey,
		OTXAPIKey: cfg.OTXAPIKey,
	}); err != nil {
		log.Printf("[!] threat-intel config seed warning: %v", err)
	}
	tiSources, err := connector.LoadSourcesFromDB(context.Background(), pool, cfg.ThreatIntelSectors, cfg.ThreatIntelRegions)
	if err != nil {
		log.Printf("[!] threat-intel config load warning: %v", err)
	}
	for _, src := range tiSources {
		log.Printf("[+] %s connector configured", src.Name())
	}
	// evStore backs TCF Phase 9 generation-attempt observability (recorded by the
	// generator, served by the API handler). The active-technique projection
	// (Phase 2 §6.2/§8) is deliberately NOT opted in here: wiring it records
	// attempts without changing which techniques generation uses.
	evStore := evidence.NewStore(pool)
	gen := connector.NewGenerator(cfg.ScenariosDir, cfg.ThreatIntelSectors, cfg.ThreatIntelRegions, engine.Profiles()).WithRegistrar(contentRegistry).
		WithComponentVersions(connector.DBComponentVersions(pool)).
		WithEvidenceStore(evStore)
	priorityEngine := threatpriority.NewEngine(pool, engine, cfg.ThreatIntelSectors, cfg.ThreatIntelRegions)
	correlationEngine := correlation.NewEngine(pool, engine)
	identityStore := threatidentity.NewStore(pool)
	if rep, err := identityStore.Backfill(context.Background()); err != nil {
		log.Printf("[!] threat identity backfill: %v", err)
	} else {
		log.Printf("[+] threat identity: %d threat(s) created; entity actor links +%d, %d unmatched, %d queued",
			rep.Threats, rep.Links.Linked, rep.Links.Unmatched, rep.Links.Queued)
	}
	if legacy, err := contentRegistry.LegacyIntelContent(context.Background()); err != nil {
		log.Printf("[!] legacy intel inventory: %v", err)
	} else if len(legacy) > 0 {
		log.Printf("[!] %d legacy name-derived intel content item(s); see GET /api/content-registry/migration-report (legacyIntel)", len(legacy))
	}
	scheduler := connector.NewProductionScheduler(tiSources, gen, engine, cfg.ThreatIntelPollHours, pool, priorityEngine, evStore, identityStore)
	tiActivitySources, err := connector.LoadActivitySourcesFromDB(context.Background(), pool)
	if err != nil {
		log.Printf("[!] threat-intel activity source load warning: %v", err)
	}
	scheduler.WithActivitySources(tiActivitySources)
	// Air-gapped bundle: the scheduler now owns detecting ti-bundle.json
	// itself (checkBundleSource, re-checked on every sync) instead of only
	// once here at boot -- a bundle dropped in later (or removed) takes
	// effect on the next sync tick, no restart needed. WithBundleDir must
	// be set before Start() since Start()'s "anything to do?" guard reads
	// it too (a bundle-only deployment with zero live connectors still
	// needs its sync loop running to ever notice the file appear).
	scheduler.WithBundleDir(cfg.TIBundleDir, integrity.VerifyScenarioFile)
	scheduler.Start()
	defer scheduler.Stop()

	// Global Search Phase 1 -- maintained multi-entity search index.
	// Reindex once synchronously at startup (a ticker-based scheduler only
	// fires after its first interval elapses, which would otherwise leave
	// search_documents empty for the first tick) then keep it fresh on a
	// 60s timer, reusing the same exercise.PollScheduler abstraction the
	// OpenAEV connector below already uses rather than a new one.
	if err := search.ReindexAll(context.Background(), pool, engine, rulesEngine, complianceMapper); err != nil {
		log.Printf("[!] search: initial reindex failed: %v", err)
	}
	searchScheduler := exercise.NewPollScheduler(60 * time.Second)
	searchScheduler.Start(func(ctx context.Context) {
		if err := search.ReindexAll(ctx, pool, engine, rulesEngine, complianceMapper); err != nil {
			log.Printf("[!] search: reindex failed: %v", err)
		}
	})
	defer searchScheduler.Stop()

	// ── OpenAEV Connector ─────────────────────────────────────────────────
	// connector.Scheduler above is hardcoded to MISP/OpenCTI/Generator — not
	// reusable here. exercise.PollScheduler is the actual generic ticker
	// abstraction in this codebase, so this reuses that instead. Ticks hourly
	// (fixed) but the job itself re-reads poll_interval_hours from
	// openaev_config each tick and no-ops if not due yet — this way an Admin
	// UI change to the interval takes effect without a server restart.
	openaevScheduler := exercise.NewPollScheduler(1 * time.Hour)
	openaevScheduler.Start(func(ctx context.Context) {
		var baseURL, token string
		var enabled bool
		var pollHours int
		var lastSyncAt *time.Time
		if err := pool.QueryRow(ctx,
			`SELECT base_url, bearer_token, enabled, poll_interval_hours, last_sync_at FROM openaev_config WHERE id = 1`,
		).Scan(&baseURL, &token, &enabled, &pollHours, &lastSyncAt); err != nil || !enabled {
			return // not configured / disabled — no-op, not an error
		}
		if lastSyncAt != nil && time.Since(*lastSyncAt) < time.Duration(pollHours)*time.Hour {
			return // not due yet
		}
		store := openaev.NewSQLStore(pool)
		importer := openaev.NewImporter(store)
		provider := openaev.NewCompositeProvider(
			openaev.NewRESTProvider(baseURL, token),
			openaev.NewExerciseRESTProvider(baseURL, token),
		)
		result, syncErr := importer.SyncAll(ctx, provider)
		status := "ok"
		lastErr := ""
		created, updated, skipped, errored := 0, 0, 0, 0
		if syncErr != nil {
			status = "error"
			lastErr = syncErr.Error()
		} else {
			created, updated, skipped, errored = result.Created, result.Updated, result.Skipped, result.Errored
		}
		if err := api.RecordOpenAEVSyncOutcome(ctx, pool, status, lastErr, created, updated, skipped, errored); err != nil {
			log.Printf("[openaev] could not record sync outcome: %v", err)
		}
		log.Printf("[openaev] sync: created=%d updated=%d skipped=%d errored=%d", created, updated, skipped, errored)
	})
	defer openaevScheduler.Stop()

	// ── Exercise Engine ───────────────────────────────────────────────────
	// Schema already ensured earlier, against the bootstrap connection.
	exStore := exercise.NewStore(pool)
	exChain := exercise.NewEvidenceChain(exStore)
	var smtpInj *exercise.SMTPInjector
	if cfg.SMTPHost != "" {
		smtpInj = exercise.NewSMTPInjector(exercise.SMTPConfig{
			Host:           cfg.SMTPHost,
			Port:           cfg.SMTPPort,
			Username:       cfg.SMTPUser,
			Password:       cfg.SMTPPass,
			FromAddr:       cfg.SMTPFrom,
			FromName:       cfg.SMTPFromName,
			TrackerBaseURL: cfg.PublicBaseURL,
		}, exStore)
	}
	var smsInj *exercise.SMSInjector
	if cfg.SMSGatewayURL != "" {
		smsInj = exercise.NewSMSInjector(exercise.SMSGatewayConfig{
			URL:       cfg.SMSGatewayURL,
			AuthToken: cfg.SMSGatewayToken,
			From:      cfg.SMSGatewayFrom,
		})
	}
	var slackInj *exercise.SlackInjector
	if cfg.SlackWebhookURL != "" {
		slackInj = exercise.NewSlackInjector(cfg.SlackWebhookURL)
	}
	var teamsInj *exercise.TeamsInjector
	if cfg.TeamsWebhookURL != "" {
		teamsInj = exercise.NewTeamsInjector(cfg.TeamsWebhookURL)
	}
	exRegistry := exercise.NewRegistry()
	exMetrics := observability.NewMetricsRegistry()
	exScheduler := exercise.NewPollScheduler(exerciseTickInterval).WithMetrics(exMetrics)
	// Alert rules run every 30s against the metrics registry. The stall rule
	// reads the exercise scheduler's tick rate, so it uses the same interval.
	alertEngine := observability.NewAlertEngine(30 * time.Second)
	for _, rule := range observability.PrebuiltRules(exMetrics, exerciseTickInterval) {
		rule.NotificationWebhook = cfg.AlertWebhook
		if err := alertEngine.AddRule(rule); err != nil {
			log.Fatalf("[!] alert rule %s: %v", rule.Name, err)
		}
	}
	activeStepsCtx, stopActiveSteps := context.WithCancel(context.Background())
	defer stopActiveSteps()
	go observability.RunActiveStepsSampler(activeStepsCtx, exMetrics, exStore.CountActiveSteps, 15*time.Second)
	// Remote-write push, only when a receiver is configured.
	remoteWriter, err := observability.NewRemoteWriter(cfg.RemoteWriteURL, exMetrics.Families)
	if err != nil {
		log.Fatalf("[!] remote_write_url: %v", err)
	}
	if remoteWriter != nil {
		go observability.RunRemoteWrite(activeStepsCtx, remoteWriter, 15*time.Second)
		log.Printf("[*] metrics remote-write enabled -> %s", cfg.RemoteWriteURL)
	}
	exExecutor := exercise.NewExecutor(exStore, exChain, exRegistry, exScheduler, nil).WithMetrics(exMetrics)
	exExecutor.WithVerification(verificationStore)
	exExecutor.RegisterBuiltins(smtpInj, smsInj, slackInj, teamsInj)
	// Google Chat (webhook) and exercise tickets (ServiceNow/Jira through the configured ticketing connectors).
	var gchatInj *exercise.GoogleChatInjector
	if cfg.GoogleChatWebhookURL != "" {
		gchatInj = exercise.NewGoogleChatInjector(cfg.GoogleChatWebhookURL)
	}
	exExecutor.RegisterChannelBuiltins(gchatInj, ticketingManager)
	exExecutor.RegisterBuiltinTriggers()
	if err := exStore.SeedBuiltinTemplates(context.Background()); err != nil {
		log.Printf("warn: seed built-in exercise templates: %v", err)
	}
	exExecutor.Start()
	exTracker := exercisetracker.New(exStore, exChain)
	log.Println("[+] Exercise engine ready")

	// ── WebSocket Hub + HTTP Router ───────────────────────────────────────
	var iocProvider ioc.Provider
	var otxAPIKey string
	if err := pool.QueryRow(context.Background(),
		`SELECT api_key FROM threat_intel_config WHERE connector='otx' AND enabled=true`,
	).Scan(&otxAPIKey); err != nil {
		otxAPIKey = "" // no row, or not enabled -- same as OTX_API_KEY unset before this change
	}
	if otxAPIKey != "" {
		var err error
		iocProvider, err = ioc.NewProvider(ioc.Config{Provider: "otx", APIKey: otxAPIKey})
		if err != nil {
			log.Printf("[!] ioc provider init warning: %v", err)
		} else {
			log.Println("[+] IOC threat-intel provider ready (OTX)")
			reportingEngine.WithThreatIntelProvider(iocProvider.Name())
		}
	}

	// EmailGW real-run execution -- env-var-only, same posture as the
	// M365 Defender live adapter's own existing test gating
	// (AUDSPECT_EMAILGW_DEFENDER_*). No credential-UI exists yet (see
	// docs/emailgw-mastery-qa-log.md); nil/zero below just leaves
	// TriggerEmailGWRun refusing with 503, same as CALDERA_URL unset.
	var emailgwProvider emailgwefficacy.MailEvidenceProvider
	var emailgwInjectionTarget emailgwefficacy.InjectionTarget
	var emailgwOutboundSender emailgwefficacy.OutboundSender
	// emailgwEnvironment is an explicit, operator-set declaration of
	// whether real EmailGW runs are against a lab/test tenant or a
	// genuine customer tenant -- see emailgwrun.Environment's own doc
	// comment. Defaults to EnvironmentLab (anything other than the
	// literal "customer" value is read as lab) so a time-based metric
	// can never silently count a run as customer evidence by accident.
	emailgwEnvironment := emailgwrun.EnvironmentLab
	if os.Getenv("AUDSPECT_EMAILGW_TENANT_ENVIRONMENT") == string(emailgwrun.EnvironmentCustomer) {
		emailgwEnvironment = emailgwrun.EnvironmentCustomer
	}
	emailgwTenantID := os.Getenv("AUDSPECT_EMAILGW_DEFENDER_TENANT_ID")
	emailgwClientID := os.Getenv("AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID")
	emailgwClientSecret := os.Getenv("AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET")
	if emailgwTenantID != "" && emailgwClientID != "" && emailgwClientSecret != "" {
		emailgwDefenderClient := defender.New(defender.Config{
			TenantID:     emailgwTenantID,
			ClientID:     emailgwClientID,
			ClientSecret: emailgwClientSecret,
		})
		emailgwProvider = emailgwefficacy.NewDefenderMailEvidenceProviderFromClient(emailgwDefenderClient)
		emailgwInjectionTarget = emailgwefficacy.InjectionTarget{
			HELODomain: os.Getenv("AUDSPECT_EMAILGW_INJECTION_HELO_DOMAIN"),
			TargetMX:   os.Getenv("AUDSPECT_EMAILGW_INJECTION_TARGET_MX"),
			RelayHost:  os.Getenv("AUDSPECT_EMAILGW_INJECTION_RELAY_HOST"),
		}
		// Outbound DLP scenarios (e.g. OutboundDLPExpectation) send via
		// Graph sendMail under the same app registration/tenant, so this
		// reuses emailgwDefenderClient directly rather than constructing
		// a second one -- same token cache, no new credential env vars.
		emailgwOutboundSender = emailgwefficacy.NewGraphOutboundSender(emailgwDefenderClient)
		log.Println("[+] EmailGW real-run execution ready")
	}

	// Full Variant Sweep — server-owned orchestration (survives reloads/
	// browser crashes). Ticks every 5s, matching the Exercise engine's own
	// cadence, since variant runs take real wall-clock time (agent
	// execution + result submission) -- no need for tighter polling.
	vexSweepStore := vexsweep.NewStore(pool)
	vexSweepScheduler := exercise.NewPollScheduler(5 * time.Second)
	vexSweepDispatcher := vexsweep.NewDispatcher(vexSweepStore, func(ctx context.Context, variantRunID string) (string, error) {
		var status string
		err := pool.QueryRow(ctx, `SELECT status FROM variant_runs WHERE id = $1`, variantRunID).Scan(&status)
		return status, err
	})

	// Endpoint Mastery Full Sweep — same server-owned orchestration pattern
	// as Full Variant Sweep, ticking every 5s.
	emSweepStore := emsweep.NewStore(pool)
	emSweepScheduler := exercise.NewPollScheduler(5 * time.Second)
	emSweepDispatcher := emsweep.NewDispatcher(emSweepStore, func(ctx context.Context, scenarioRunID string) (string, error) {
		var status string
		err := pool.QueryRow(ctx, `SELECT status FROM scenario_runs WHERE id = $1`, scenarioRunID).Scan(&status)
		return status, err
	})

	// Generic TAXII 2.1 connector -- deliberately its own Manager, not
	// wired into the connector.Scheduler above (Phase 1 has no ThreatActor
	// output; see docs/superpowers/specs/2026-08-13-taxii-connector-phase1-design.md).
	taxiiStore := taxii.NewStore(pool)
	taxiiManager := taxii.NewManager(pool, taxiiStore)

	// Fleet Job Engine -- generic Job/JobTarget infrastructure. Ticks every
	// 5s, same cadence as vexSweepScheduler. internal/jobs knows nothing
	// about remediation; WithJobsDispatcher (below) wires in the one V1
	// consumer, batch remediation.
	jobsStore := jobs.NewStore(pool)
	jobsDispatcher := jobs.NewDispatcher(jobsStore)
	jobsScheduler := exercise.NewPollScheduler(5 * time.Second)

	// Phase 7 -- Job-Event Notifications. No separate ticker: events are
	// emitted synchronously from jobsDispatcher.Tick() and CancelJob via
	// the NotifyFn hook wired in WithJobsDispatcher/WithNotifications below.
	notificationsStore := notifications.NewStore(pool)

	// Initiative layer -- groups related Jobs (possibly of different types)
	// into one auditable security initiative. No ticker of its own; it's
	// purely a relationship/aggregation layer over the Job Engine above.
	initiativesStore := initiatives.NewStore(pool)

	// Deployment command-signing key (B4) -- a separate trust domain from
	// the mTLS deployment CA below: its own directory, its own
	// generate-or-load call, its own fail-closed check. Must be ready
	// before hub is constructed, since Hub signs every execution-triggering
	// command it sends (internal/ws/hub.go's SendToAgent).
	// SIGNING_DIR (no BAS_ prefix) mirrors config.go's PKI_DIR naming
	// convention exactly -- verified against config/config.go:312 rather
	// than assumed.
	signingDir := os.Getenv("SIGNING_DIR")
	if signingDir == "" {
		signingDir = "/etc/audspect/signing"
	}
	signingKeyPath := filepath.Join(signingDir, "command-signing.key")
	_, signingKeyStatErr := os.Stat(signingKeyPath)
	signingKeyExistedBefore := signingKeyStatErr == nil

	// Check BEFORE generating, not after: LoadOrGenerateSigningKey persists
	// a freshly generated key to disk as a side effect. Checking afterward
	// means a first boot that correctly fails closed still leaves the new
	// key file on disk -- under this service's restart: unless-stopped
	// policy, the NEXT boot sees signingKeyExistedBefore=true and skips
	// the check entirely, silently succeeding on the second try. Checking
	// first means every restart re-evaluates the same on-disk state until
	// an operator actually resolves it (or passes BAS_CONFIRM_NEW_SIGNING_KEY).
	if err := checkSigningKeyNotSilentlyRotated(context.Background(), pool, signingKeyExistedBefore); err != nil {
		log.Fatalf("[FATAL] %v", err)
	}
	signingKey, err := cmdsigning.LoadOrGenerateSigningKey(signingDir)
	if err != nil {
		log.Fatalf("load/generate command-signing key: %v", err)
	}
	log.Printf("[*] command-signing key ready: %s", signingKey.KeyID())

	hub := ws.NewHub()
	hub.SetSigner(signingKey.PrivateKey())
	hub.SetAllowedOrigin(cfg.PublicBaseURL) // F3: empty is valid -- ServeBrowserWS falls back to same-origin-only
	licenseMonitorCtx, licenseMonitorCancel := context.WithCancel(context.Background())
	defer licenseMonitorCancel()
	license.StartMonitor(licenseMonitorCtx, cfg.LicensePath, 5*time.Minute, func() {
		hub.CloseAllAgentConnections()
	})
	caKeyPath := filepath.Join(cfg.PKIDir, "ca-key.pem")
	_, caKeyStatErr := os.Stat(caKeyPath)
	caKeyExistedBefore := caKeyStatErr == nil

	// Check BEFORE generating -- same reordering as the signing key above,
	// and for the identical reason: LoadOrGenerateCA persists a freshly
	// generated CA to disk as a side effect, so checking afterward means
	// this service's restart: unless-stopped policy silently skips the
	// check on the very next boot after a correctly-failed first one.
	if err := checkCANotSilentlyRotated(context.Background(), pool, caKeyExistedBefore); err != nil {
		log.Fatalf("[FATAL] %v", err)
	}
	ca, err := pki.LoadOrGenerateCAWithSANs(cfg.PKIDir, splitServerSANs(cfg.ServerSANs))
	if err != nil {
		log.Fatalf("[FATAL] load/generate deployment CA: %v", err)
	}

	networkVP, err := networkgraph.LoadVantagePoint()
	if err != nil {
		log.Printf("[WARN] network discovery vantage point not configured: %v -- /api/network-discovery-runs will return 503 until NETWORK_VANTAGE_POINT_ID and NETWORK_VANTAGE_POINT_POSITION are both set", err)
	}

	// Cloud settings (account allow-list, Azure secrets file, discovery gate) are
	// validated before the handler is built. A bad setting stops startup.
	cloudSettings, err := api.LoadCloudSettings(observability.NewDefaultCloudMetrics())
	if err != nil {
		log.Fatalf("[FATAL] cloud settings: %v", err)
	}

	// Credential store for reference columns. A missing or invalid key leaves the store nil: references then fail their own
	// operation, and plaintext columns keep working (see secretstore.Resolve).
	// BAS_KMS=vault selects the customer-controlled envelope store (REQ-039); unset keeps the existing pgcrypto store.
	secretStore, secretErr := secretstore.OpenConfigured(pool, secretstore.DefaultKeyPath, os.Getenv)
	if secretErr != nil {
		log.Printf("[secretstore] credential references unavailable: %v", secretErr)
	}

	// API BAS assessment execution. Disabled unless BAS_APIBAS_RUNNER names the runner binary and the secret store is usable;
	// the job endpoints then answer 503. Jobs left running by an earlier process are failed now and periodically after.
	var apibasJobs *apibasjobs.Service
	if runnerPath := os.Getenv("BAS_APIBAS_RUNNER"); runnerPath != "" && secretStore != nil {
		svc, jerr := apibasjobs.New(pool, secretStore, apibasjobs.Config{RunnerPath: runnerPath})
		if jerr != nil {
			log.Printf("[apibas] job execution disabled: %v", jerr)
		} else {
			apibasJobs = svc
			if n, rerr := svc.ReconcileStale(context.Background(), 0); rerr != nil {
				log.Printf("[apibas] startup reconcile failed: %v", rerr)
			} else if n > 0 {
				log.Printf("[apibas] failed %d job(s) left running by an earlier process", n)
			}
			go func() {
				for range time.Tick(5 * time.Minute) {
					if _, rerr := svc.ReconcileStale(context.Background(), 30*time.Minute); rerr != nil {
						log.Printf("[apibas] reconcile failed: %v", rerr)
					}
				}
			}()
		}
	} else {
		log.Printf("[apibas] job execution disabled: set BAS_APIBAS_RUNNER and provision the encryption key to enable it")
	}

	// Segmentation lab: runs only when SEGMENTATION_LAB_DIR names a lab checkout. A run left in progress by a
	// previous process is failed here, so the single-run guard cannot stay stuck after a crash.
	segStore := runstore.New(pool)
	if n, serr := segStore.FailStale(context.Background(), "interrupted by server restart"); serr != nil {
		log.Printf("[WARN] segmentation stale-run sweep: %v", serr)
	} else if n > 0 {
		log.Printf("[INFO] segmentation: failed %d run(s) left in progress by a previous process", n)
	}
	var segService *segprobe.Service
	if labDir := os.Getenv("SEGMENTATION_LAB_DIR"); labDir != "" {
		compose := filepath.Join(labDir, "docker-compose.yml")
		segService = segprobe.NewService(segStore, filepath.Join(labDir, "scenarios"), func() segprobe.LabProvider {
			return segprobe.NewDockerProvider(compose)
		})
		log.Printf("[INFO] segmentation lab enabled: %s", labDir)
	}
	handler := api.New(pool, hub, engine, cfg.JWTSecret).
		WithSecretStore(secretStore).
		WithAPIBASJobs(apibasJobs).
		WithSegmentation(segService, segStore).
		WithCloudSettings(cloudSettings).
		WithDeploymentClass(cfg.Classification()).
		WithEvidenceStore(evStore).
		WithCaldera(cfg.CalderaURL, cfg.CalderaAPIKey).
		WithART(artStore).
		WithCalderaStore(calderaStore).
		WithContentSeed(cfg.ARTDir, cfg.ARTPayloadDir, cfg.KEVFile, cfg.ARTContentVersion).
		WithEPSSFile(cfg.EPSSFile).
		WithAgentSecret(cfg.AgentSecret).
		WithEnrollmentMode(enrollmentModeFromEnv()).
		WithIngestAPIKey(cfg.IngestAPIKey).
		WithAdvertisedPorts(cfg.AdvertisedMTLSPort, cfg.AdvertisedEnrollPort).
		WithPKI(ca).
		WithPKIDir(cfg.PKIDir).
		WithCommandSigningKey(signingKey).
		WithMetricsToken(cfg.MetricsToken).
		WithMetrics(exMetrics).
		WithManifest(manifest).
		WithCompliance(complianceMapper).
		WithControlHealth(controlHealthMapper).
		WithEndpointRiskTaxonomy(endpointRiskTaxonomy).
		WithEOLCatalog(eolCatalog).
		WithRemediationCatalog(remediationCatalog).
		WithJobsDispatcher(jobsStore, jobsDispatcher).
		WithInitiatives(initiativesStore).
		WithNotifications(notificationsStore).
		WithReporting(reportingEngine).
		WithScheduler(scheduler).
		WithThreatPriority(priorityEngine).
		WithCorrelation(correlationEngine).
		WithTicketing(ticketingManager).
		WithLicensePath(cfg.LicensePath).
		WithPublicBaseURL(cfg.PublicBaseURL).
		WithExercise(exStore, exExecutor, exChain).
		WithK8sScenario(buildK8sClusterService(pool)).
		WithK8sAnalysis(buildK8sAnalysisRunner()).
		WithVerificationStore(verificationStore).
		WithRelationshipStore(relationshipStore).
		WithAdvisoryStore(advisory.NewStore(pool)).
		WithRuleLibrary(rulesEngine).
		WithVexSweep(vexSweepStore, vexSweepDispatcher).
		WithEMSweep(emSweepStore, emSweepDispatcher).
		WithTAXII(taxiiStore, taxiiManager).
		// Aleef API discovery. Token references resolve from ALEEF_SECRET_* environment variables (api.AleefEnvSecrets).
		WithAleef(aleefstore.New(pool), nil).
		WithIOCProvider(iocProvider).
		WithNetworkVantagePoint(networkVP).
		WithEmailGWRun(emailgwProvider, emailgwInjectionTarget, emailgwEnvironment).
		WithEmailGWOutboundSender(emailgwOutboundSender).
		WithReportSMTP(exercise.SMTPConfig{
			Host:     cfg.SMTPHost,
			Port:     cfg.SMTPPort,
			Username: cfg.SMTPUser,
			Password: cfg.SMTPPass,
			FromAddr: cfg.SMTPFrom,
			FromName: cfg.SMTPFromName,
		})

	// Aleef campaigns this process did not finish (killed or crashed) are marked interrupted before any
	// new run can start. Their target objects may remain; the run records say so.
	if err := handler.RecoverAleefRuns(context.Background()); err != nil {
		log.Printf("[!] aleef run recovery: %v", err)
	}

	// Resume every EmailGW run a previous process restart abandoned
	// mid-wait (see internal/api.RecoverEmailGWRuns's own doc comment).
	// Backgrounded: boot must never block on runs that may legitimately
	// still be waiting out a long response-scenario dwell window.
	if emailgwProvider != nil {
		go func() {
			if err := api.RecoverEmailGWRuns(context.Background(), pool, emailgwProvider, emailgwInjectionTarget, emailgwOutboundSender, emailgwEnvironment); err != nil {
				log.Printf("[!] emailgw run recovery: %v", err)
			}
			// Closes the narrower restart race RecoverEmailGWRuns
			// doesn't cover: a campaign stage whose run already
			// finished before the process died, but whose campaign
			// was never advanced past it (see RecoverEmailGWCampaigns'
			// own doc comment).
			if err := api.RecoverEmailGWCampaigns(context.Background(), pool, emailgwProvider, emailgwInjectionTarget, emailgwOutboundSender, emailgwEnvironment); err != nil {
				log.Printf("[!] emailgw campaign recovery: %v", err)
			}
		}()
		// Settles phishing dispatches whose EmailGW run finished while nobody was reading
		// them. A dispatch that is never read would otherwise stay running.
		log.Printf("[killchain] live campaign stages enabled=%v (KILLCHAIN_LIVE_STAGES_ENABLED)", api.LiveCampaignStagesEnabled())
		// Resolves kill-chain stages dispatched before the last shutdown. It only
		// collects finished runs and marks the rest interrupted. It never starts one.
		if err := api.RecoverKillChainCampaigns(context.Background(), pool, engine); err != nil {
			log.Printf("[!] killchain recovery: %v", err)
		}
		go api.RunPhishingDispatchPoller(context.Background(), pool, time.Minute)
	}

	// OpenAEV scenarios sync on a timer, so new scenarios appear without a manual sync.
	// A disabled connector is skipped quietly.
	go api.StartOpenAEVAutoSync(context.Background(), pool, time.Hour)

	// Content registry migration marker: only after a clean scenario load with zero intake
	// infrastructure failures, so a partial intake never ends custom-file grandfathering. A failure here is
	// logged and retried next boot (marker stays absent); it never blocks boot.
	if scenarioLoadErr == nil && bootIntakeFailures == 0 {
		if inv, first, err := contentRegistry.CompleteMigration(context.Background()); err != nil {
			log.Printf("[contentregistry] migration inventory: %v", err)
		} else if first {
			log.Printf("[contentregistry] migration complete: %d intel scenario(s) now DRAFT, %d schedule(s) and %d campaign(s) affected, %d custom scenario(s) grandfathered, %d builtin file(s) refused",
				len(inv.IntelDrafted), len(inv.AffectedSchedules), len(inv.AffectedCampaigns), len(inv.CustomGrandfathered), len(inv.BuiltinRefused))
		}
	} else {
		log.Printf("[contentregistry] migration deferred: %d intake failures (load error: %v)", bootIntakeFailures, scenarioLoadErr)
	}

	// The lab flag follows the configured ID in BOTH directions, every start. A set ID makes that agent the sole
	// factory lab (is_factory_lab is required for dispatch, see EnsureSoleFactoryLabAgent) so an operator never
	// flags it by hand; an EMPTY ID clears every flag. Without the empty case, removing VALIDATION_LAB_AGENT_ID
	// from setup.conf left the old agent flagged in the database, and ordinary runs on it were refused as "lab
	// agent" with the lab itself switched off. Non-fatal: the agent may just not be enrolled yet.
	if err := validationlab.EnsureSoleFactoryLabAgent(context.Background(), pool, cfg.ValidationLabAgentID); err != nil {
		log.Printf("[validationlab] WARNING: could not apply is_factory_lab for %q: %v", cfg.ValidationLabAgentID, err)
	}
	// Lab-only spray and guessing exemption: is_spray_lab follows SPRAY_LAB_AGENT_ID in both directions, like the
	// factory flag. An empty value clears it, so the exemption is off unless an operator sets the variable.
	if err := api.EnsureSoleSprayLabAgent(context.Background(), pool, cfg.SprayLabAgentID); err != nil {
		log.Printf("[spraylab] WARNING: could not apply is_spray_lab for %q: %v", cfg.SprayLabAgentID, err)
	}
	// CI validation gate (REQ-057): start one lab run and read its verdict, behind a dedicated CI token.
	handler.SetCIGate(cigate.NewHandler(
		cigate.NewService(pool, contentRegistry, handler, cfg.ValidationLabAgentID),
		cigate.NewStore(pool),
	))
	if cfg.ValidationLabAgentID == "" {
		log.Printf("[validationlab] disabled: VALIDATION_LAB_AGENT_ID is not set, so no agent is a factory lab")
	}
	if cfg.ValidationLabAgentID != "" {
		pollMinutes := cfg.ValidationLabPollMinutes
		if pollMinutes <= 0 {
			pollMinutes = 5
		}
		validationOrchestrator := validationlab.NewOrchestrator(
			pool, contentRegistry, handler, cfg.ValidationLabAgentID, time.Duration(pollMinutes)*time.Minute,
		)
		validationTimeout := validationlab.ClampValidationTimeout(cfg.ValidationLabTimeoutMinutes)
		validationOrchestrator.SetTimeout(validationTimeout)
		validationOrchestrator.Start()
		gen.SetNewDraftHook(validationOrchestrator.Kick) // REQ-055: a new generated draft starts validating now, not at the next poll
		log.Printf("[validationlab] enabled, lab agent %s, poll every %dm, run timeout %s", cfg.ValidationLabAgentID, pollMinutes, validationTimeout)
	} else {
		log.Println("[validationlab] disabled (VALIDATION_LAB_AGENT_ID not set)")
	}

	startAuditPurge(context.Background(), cfg, adminPool, pool)
	vexSweepScheduler.Start(func(ctx context.Context) {
		if err := vexSweepDispatcher.Tick(ctx); err != nil {
			log.Printf("[vexsweep] tick: %v", err)
		}
	})
	defer vexSweepScheduler.Stop()

	// Scheduled + emailed reports: check every 5 minutes for due schedules and
	// deliver them by email (no-op until an operator creates schedules and SMTP
	// is configured). The tick itself decides due-ness per schedule.
	reportSchedScheduler := exercise.NewPollScheduler(5 * time.Minute)
	reportSchedScheduler.Start(handler.RunReportScheduleTick)
	defer reportSchedScheduler.Stop()
	log.Println("[+] Scheduled-report poller started")

	emSweepScheduler.Start(func(ctx context.Context) {
		if err := emSweepDispatcher.Tick(ctx); err != nil {
			log.Printf("[emsweep] tick: %v", err)
		}
	})
	defer emSweepScheduler.Stop()

	// Never-started run watchdog — see ReapNeverStartedRuns for why this is
	// needed: SendToAgent (ws.Hub) reports success once a message is
	// queued, not once it's actually delivered, so a large dispatch that
	// fails mid-write can leave a run "running" at 0-of-0 forever with
	// nothing to surface the failure. 30s tick is generous against the 60s
	// guard -- catches a stuck run within one, at most two, ticks.
	dispatchWatchdogScheduler := exercise.NewPollScheduler(30 * time.Second)
	dispatchWatchdogScheduler.Start(func(ctx context.Context) {
		if err := handler.ReapNeverStartedRuns(ctx); err != nil {
			log.Printf("[dispatch] never-started watchdog: %v", err)
		}
		// Runs the same tick, independently -- one failing must not skip
		// the other. See ReapAbandonedRuns for why this exists: an agent
		// that never reconnects at all (vs. a brief blip its own
		// disconnectGracePeriod watchdog already self-heals) would
		// otherwise leave its run "Running" until the unrelated, purely
		// reactive 2h staleRunGuard happens to fire.
		if err := handler.ReapAbandonedRuns(ctx); err != nil {
			log.Printf("[dispatch] abandoned-run watchdog: %v", err)
		}
		// Runs the same tick too -- the run-level wall-clock budget
		// (staleRunGuard, 2h). Previously enforced only reactively at a
		// new dispatch to the same agent; this makes it proactive so a
		// run wedged on a still-reachable agent doesn't sit "running"
		// forever. See ReapStaleRuns.
		if err := handler.ReapStaleRuns(ctx); err != nil {
			log.Printf("[dispatch] stale-run watchdog: %v", err)
		}
	})
	defer dispatchWatchdogScheduler.Stop()

	if err := taxiiManager.Start(context.Background()); err != nil {
		log.Printf("[taxii] manager start: %v", err)
	}
	defer taxiiManager.Stop()

	jobsScheduler.Start(func(ctx context.Context) {
		if err := jobsDispatcher.Tick(ctx); err != nil {
			log.Printf("[jobs] tick: %v", err)
		}
	})
	defer jobsScheduler.Stop()

	slaScheduler := exercise.NewPollScheduler(5 * time.Minute)
	slaScheduler.Start(func(ctx context.Context) {
		if err := handler.TickSLABreaches(ctx); err != nil {
			log.Printf("[sla] tick: %v", err)
		}
	})
	defer slaScheduler.Stop()

	rateLimitPerMin := 0
	if cfg.RateLimitEnabled {
		rateLimitPerMin = cfg.RateLimitPerMin
	}
	router := api.Mount(handler, hub, cfg.JWTSecret, cfg.AgentSecret, StaticHandler(cfg.CSPMode), rateLimitPerMin, cfg.RateLimitBurst, exTracker)

	// Tracing: exports only when BAS_OTLP_ENDPOINT / otlp_endpoint is set. The
	// request span wraps the agent and dashboard listeners either way; without
	// an exporter the provider is a no-op.
	tracerProvider := observability.NewTracerProviderWithConfig(&observability.OTelConfig{
		Enabled:     cfg.OTLPEndpoint != "",
		Exporters:   observability.ExporterConfig{TempoEndpoint: cfg.OTLPEndpoint},
		ServiceName: "audspect-orchestrator",
	})
	tracedRouter := observability.RequestSpanMiddleware(tracerProvider.Tracer("audspect-orchestrator"), router)

	// ── Agent Staleness Monitor ───────────────────────────────────────────
	// Marks agents offline if no heartbeat received within 90 seconds and
	// broadcasts the change so the dashboard updates in real time.
	go runStalenessMonitor(pool, hub)

	// ── TCF SLA Pipeline-Event Reconciler ─────────────────────────────────
	// Backfills at boot and heals gaps every 5 minutes: forward ledger writes
	// are log-and-continue outside the source transaction, so a crash between
	// a source write and its ledger insert leaves a gap. Idempotent.
	go runPipelineEventReconciler(pool)

	// ── ITSM Auto-Revalidation Loop ───────────────────────────────────────
	// Every 2 minutes: checks for findings whose ITSM ticket was resolved but
	// BAS has not yet re-confirmed. Dispatches a targeted single-technique
	// posture re-run on the original agent. Results in the audit log + WS push.
	go handler.StartRevalidationLoop(context.Background())
	// Scheduled API BAS assessments: due schedules are claimed and queued once a minute. A server with job execution disabled
	// records each due run as not run instead of leaving it pending.
	handler.StartAPIBASScheduler(context.Background(), time.Minute)

	// ── Attack-Path Scheduler ─────────────────────────────────────────────
	// Ticks every 60 s and re-dispatches fleet-wide attack-path collection
	// when the operator-configured interval has elapsed.
	api.StartAttackPathScheduler(context.Background(), pool, hub)

	// ── Dashboard Snapshot Scheduler ──────────────────────────────────────
	// Snapshots fleet-wide risk/exposure/detection-coverage into
	// dashboard_snapshots once a day, powering the Executive Dashboard tab's
	// trend charts.
	api.StartDashboardScheduler(context.Background(), pool)

	// ── EmailGW Metrics Snapshot Scheduler (Workstream 3) ─────────────────
	// Snapshots real MTTD/MTTR time-based metrics, both environments, into
	// email_gw_metrics_snapshots once a day -- real history for a future
	// trend view, same shape as the Dashboard scheduler above.
	api.StartEmailGWMetricsScheduler(context.Background(), pool)

	// ── Attack-Path Job Monitor ───────────────────────────────────────────
	// Every 15 s: enforces ack-window (dispatched→delivery_failed if no ACK
	// within 30 s) and expires_at (running/queued→timed_out).
	handler.StartAPJobMonitor(context.Background())

	// ── Orchestrator Self-Integrity ────────────────────────────────────────
	// Verified synchronously, HERE, before any of the listeners started
	// below accept a connection — so there is no window where protected
	// endpoints are reachable on an unverified binary. A critical outcome
	// does not exit the process (an admin must still be able to log in and
	// see/acknowledge the alert) -- it sets DispatchBlocked via the same
	// tamper_events/broadcast path every other tamper type already uses.
	// Re-verified on every watcher tick thereafter (see
	// RegisterSelfIntegrityManifest below and watcher.go's StartWatcher).
	// See docs/superpowers/specs/2026-10-18-orchestrator-self-integrity-design.md.
	integrity.RegisterSelfIntegrityManifest(integrity.DefaultManifestPath)
	switch integrity.CheckSelfIntegrity(pool, hub, integrity.DefaultManifestPath) {
	case integrity.SelfIntegrityCritical:
		log.Println("[!!] Orchestrator self-integrity check FAILED at startup — dispatch suspended until an admin acknowledges")
	case integrity.SelfIntegrityOK:
		log.Println("[+] Orchestrator self-integrity verified")
	case integrity.SelfIntegrityDisabled:
		log.Println("[integrity] self-integrity check disabled for this build (not built via the release pipeline)")
	case integrity.SelfIntegrityInspectionError:
		log.Println("[integrity] self-integrity check inconclusive at startup — will retry on the next watcher tick")
	}

	// ── Filesystem Integrity Watcher ──────────────────────────────────────
	// Polls protected on-disk paths every 15 seconds. Any unexpected
	// modification, deletion, or creation is logged, persisted to
	// tamper_events, and broadcast to all dashboard browsers via WebSocket.
	// Builtin scenario & manifest changes also set DispatchBlocked to true.
	integrity.WatchPaths([]struct {
		Path     string
		Severity string
	}{
		{Path: "./agents/BINARIES.sha256", Severity: "critical"},
		// The manifest's signature. Without it, deleting the .sig would go
		// unnoticed while the orchestrator ran; the next restart would fail
		// closed, but only then.
		{Path: "./agents/BINARIES.sha256.sig", Severity: "critical"},
		{Path: cfg.LicensePath, Severity: "critical"},
	})
	// The dashboard is hash-verified at startup (StaticHandler), but that check
	// runs ONCE. http.FileServer reads from disk per request, so a file edited
	// while the orchestrator is running was served immediately and went
	// undetected until the next restart — an attacker could alter displayed
	// scores, hide findings, or inject script. Every served dashboard file, not
	// only index.html (G1c): the watcher closes the running-process window for
	// the whole manifest.
	var wwwWatch []struct {
		Path     string
		Severity string
	}
	for _, p := range wwwRootWatchList(resolveWWWRoot()) {
		wwwWatch = append(wwwWatch, struct {
			Path     string
			Severity string
		}{Path: p, Severity: "critical"})
	}
	integrity.WatchPaths(wwwWatch)
	integrity.WatchDir(cfg.ScenariosDir, "critical")
	go integrity.StartWatcher(context.Background(), pool, hub)
	log.Println("[+] Filesystem integrity watcher started")

	// ── Detection Retention ───────────────────────────────────────────────
	// Prunes raw detection alert blobs older than 30 days daily (summaries are
	// kept forever) so large BAS environments don't accumulate huge JSON blobs.
	detect.StartRetention(context.Background(), pool)

	// ── IOC Expiration ───────────────────────────────────────────────────
	// Transitions stale iocs rows to 'expired' daily -- the first real use of
	// that lifecycle status since Phase 0+A defined it.
	iocregistry.StartExpiration(context.Background(), pool, iocregistry.DefaultStaleAfter)

	// ── DNS Tunneling Exfiltration Sink ───────────────────────────────────
	// Second channel of the DLP sink-verification architecture (see
	// docs/superpowers/specs/2026-08-19-dns-tunneling-exfiltration-channel-design.md).
	// Independently enable/disable-able; a bind failure is logged and
	// reflected in Status(), never fatal to the rest of the orchestrator.
	if cfg.DNSSinkEnabled {
		dnssink.StartListener(context.Background(), ":53", dnssink.DomainSuffix, pool)
	} else {
		log.Println("[dnssink] disabled via DNS_SINK_ENABLED=false")
	}

	// ── SFTP Exfiltration Sink ────────────────────────────────────────────
	// Third channel of the DLP sink-verification architecture (see
	// docs/superpowers/specs/2026-09-01-sftp-exfiltration-channel-design.md).
	// Independently enable/disable-able; a bind failure is logged and
	// reflected in Status(), never fatal to the rest of the orchestrator.
	if cfg.SFTPSinkEnabled {
		sftpsink.StartListener(context.Background(), ":22", pool)
	} else {
		log.Println("[sftpsink] disabled via SFTP_SINK_ENABLED=false")
	}

	// ── SMTP Exfiltration Sink ────────────────────────────────────────────
	// Fourth channel of the DLP sink-verification architecture (see
	// docs/superpowers/specs/2026-09-01-smtp-exfiltration-channel-design.md).
	// Independently enable/disable-able; a bind failure is logged and
	// reflected in Status(), never fatal to the rest of the orchestrator.
	if cfg.SMTPSinkEnabled {
		smtpsink.StartListener(context.Background(), ":587", pool)
	} else {
		log.Println("[smtpsink] disabled via SMTP_SINK_ENABLED=false")
	}

	// The server's TLS identity is its own certificate signed by the CA (audit F-10), not the CA certificate
	// itself. It renews while the server runs and never changes the CA agents trust.
	// During a planned CA rotation the previous CA stays trusted for the agent certificates it issued.
	trustedRoots, err := pki.TrustedClientRoots(cfg.PKIDir)
	if err != nil {
		log.Fatalf("[FATAL] CA rotation files are inconsistent: %v", err)
	}
	serverCerts, err := pki.NewServerCertSource(ca, cfg.PKIDir, splitServerSANs(cfg.ServerSANs))
	if err != nil {
		log.Fatalf("[FATAL] build server TLS identity: %v", err)
	}
	serverTLSCert, err := serverCerts.GetCertificate(nil)
	if err != nil {
		log.Fatalf("[FATAL] build server TLS identity: %v", err)
	}

	// 9443 — mandatory mTLS, canonical secure endpoint for enrolled agents
	// (normal operation + certificate renewal). Never weaken this to
	// VerifyClientCertIfGiven -- see spec Section 1.
	mtlsHandler := api.WithMTLSIdentity(tracedRouter)
	mtlsSrv := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.HTTPPort),
		Handler: mtlsHandler,
		TLSConfig: pki.NewAgentTLSConfigWithRoots(serverCerts.GetCertificate, trustedRoots, func(serial, agentID string) (bool, error) {
			// Fail closed: a database error refuses the connection (see pki.NewAgentTLSConfig).
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			return handler.AgentCertRevoked(ctx, serial, agentID)
		}),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// 9444 — TLS server-authenticated only, NO client cert required.
	// Permanent infrastructure for onboarding brand-new agents (not a
	// migration bridge) -- see spec Section 1 for why this listener must
	// exist even after B2 retires the legacy port.
	enrollSrv := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.EnrollHTTPPort),
		Handler: api.MountEnrollment(handler), // enrollment + /health ONLY, never the full router
		TLSConfig: &tls.Config{
			GetCertificate: serverCerts.GetCertificate,
			MinVersion:     tls.VersionTLS12,
			ClientAuth:     tls.NoClientCert,
		},
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// 9000 — temporary legacy plaintext listener, unchanged behavior, for
	// pre-migration agents only. Retired entirely by the separately-scoped
	// B2 work.
	legacySrv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.LegacyHTTPPort),
		Handler:      api.WithLegacyListenerTag(router), // logged/counted distinctly (spec Section 4 step 4)
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Dashboard (default :9543) — browser dashboard: static SPA, JWT-
	// authenticated API, /ws/browser. Server-cert-only TLS, no client-cert
	// requirement -- a browser has none, and this listener exists
	// specifically so browser traffic doesn't need one (unlike the mTLS
	// agent listener). Uses an operator-supplied certificate
	// (cfg.DashboardTLSCertPath/KeyPath, from install.sh's pre-existing
	// BAS_TLS/TLS_CERT/TLS_KEY option, previously dormant) when configured,
	// falling back to the deployment CA's own self-signed certificate
	// otherwise -- browsers show a warning for the self-signed fallback,
	// which is expected and documented in docs/guides/upgrade-guide.md,
	// not a bug.
	dashboardTLSCert, err := resolveDashboardTLSCert(*cfg, *serverTLSCert)
	if err != nil {
		log.Fatalf("[FATAL] load dashboard TLS cert/key (TLS_CERT=%s, TLS_KEY=%s): %v", cfg.DashboardTLSCertPath, cfg.DashboardTLSKeyPath, err)
	}
	dashboardTLS := &tls.Config{Certificates: []tls.Certificate{dashboardTLSCert}, ClientAuth: tls.NoClientCert}
	if cfg.DashboardTLSCertPath == "" || cfg.DashboardTLSKeyPath == "" {
		// No operator certificate: present the server certificate, which renews while the server runs.
		dashboardTLS = &tls.Config{GetCertificate: serverCerts.GetCertificate, ClientAuth: tls.NoClientCert}
	}
	dashboardSrv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.DashboardHTTPPort),
		Handler:      tracedRouter,
		TLSConfig:    dashboardTLS,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// dbsim job reaper: settles run jobs whose deadline passed or whose agent stayed offline.
	go handler.StartDBSimReaper(context.Background(), 30*time.Second)
	go func() {
		log.Printf("[*] BAS Orchestrator mTLS listening on :%d", cfg.HTTPPort)
		if err := mtlsSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] mTLS listen: %v", err)
		}
	}()
	// Record the phishing identity allowlist to the audit log. A write failure is
	// logged, not fatal: the identity scenarios fail closed without an allowlist.
	if err := handler.RecordPhishingScopeAtStartup(context.Background()); err != nil {
		log.Printf("[phish] identity allowlist audit: %v", err)
	}
	go func() {
		log.Printf("[*] BAS Orchestrator enrollment listener on :%d", cfg.EnrollHTTPPort)
		if err := enrollSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] enrollment listen: %v", err)
		}
	}()
	go func() {
		if !legacyListenerShouldStart(*cfg) {
			log.Printf("[*] Legacy listener disabled via BAS_LEGACY_LISTENER_ENABLED=false -- :%d not bound", cfg.LegacyHTTPPort)
			handler.AuditLogSystem(context.Background(), "legacy_listener.disabled", "",
				map[string]any{"port": cfg.LegacyHTTPPort}, "ok")
			return
		}
		log.Printf("[*] BAS Orchestrator legacy listener on :%d (temporary — retired by B2)", cfg.LegacyHTTPPort)
		if err := legacySrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] legacy listen: %v", err)
		}
	}()
	go func() {
		log.Printf("[*] BAS Orchestrator dashboard listening on :%d", cfg.DashboardHTTPPort)
		if err := dashboardSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] dashboard listen: %v", err)
		}
	}()

	// ── Graceful Shutdown ─────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("[*] Shutting down gracefully...")
	alertEngine.Stop()
	stopActiveSteps()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutCancel()
	// Cancel in-flight Aleef campaigns first and give their cleanup sweeps time to compensate what they
	// created on the target, while the rest of shutCtx remains for the servers.
	handler.ShutdownAleef(8 * time.Second)
	for _, s := range []*http.Server{mtlsSrv, enrollSrv, legacySrv, dashboardSrv} {
		if err := s.Shutdown(shutCtx); err != nil {
			log.Printf("[!] shutdown error: %v", err)
		}
	}
	if err := tracerProvider.Shutdown(shutCtx); err != nil {
		log.Printf("[!] tracer shutdown: %v", err)
	}
	log.Println("[*] Server stopped.")
}

// runPipelineEventReconciler heals gaps in the TCF SLA event ledger. The
// forward writers emit log-and-continue outside the source transaction, so a
// crash between a source write and its ledger insert leaves a gap. It runs a
// one-time full backfill at boot (since=zero), then every 5 minutes heals only
// the last 24h so the periodic pass stays O(window) rather than O(history); a
// forward gap is healed within one tick. Each pass is bounded by a timeout, and
// every emit is idempotent, so a healthy ledger is a no-op.
func runPipelineEventReconciler(pool *pgxpool.Pool) {
	const passTimeout = 5 * time.Minute
	const periodicLookback = 24 * time.Hour

	reconcile := func(since time.Time) error {
		ctx, cancel := context.WithTimeout(context.Background(), passTimeout)
		defer cancel()
		return tcv.ReconcilePipelineEvents(ctx, pool, since)
	}
	if err := reconcile(time.Time{}); err != nil {
		log.Printf("[tcv] pipeline-event backfill at boot: %v", err)
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		if err := reconcile(time.Now().Add(-periodicLookback)); err != nil {
			log.Printf("[tcv] pipeline-event reconcile: %v", err)
		}
	}
}

// runStalenessMonitor ticks every 30s and marks agents offline when their
// last heartbeat is older than 90 seconds. Broadcasts each change so the
// dashboard reflects the real status without a manual refresh.
func runStalenessMonitor(pool *pgxpool.Pool, hub *ws.Hub) {
	// Single source of truth for the offline threshold, shared with the API's
	// read-path (models.EffectiveAgentStatus) and dispatch-path (runIsStale) checks.
	staleAfter := models.AgentOfflineAfter
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		rows, err := pool.Query(context.Background(),
			`UPDATE agents
			    SET status = 'offline'
			  WHERE status != 'offline'
			    AND last_update < NOW() - $1::interval
			RETURNING agent_id, hostname, ip_address, os_version, username,
			          status, env_label, has_report, binary_hash, binary_trusted, last_update,
			          COALESCE(state, 'active'), enrolled_at`,
			staleAfter.String(),
		)
		if err != nil {
			log.Printf("[monitor] staleness query: %v", err)
			continue
		}
		for rows.Next() {
			var a models.Agent
			var stateStr string
			if err := rows.Scan(&a.AgentID, &a.Hostname, &a.IPAddress, &a.OSVersion,
				&a.Username, &a.Status, &a.EnvLabel, &a.HasReport,
				&a.BinaryHash, &a.BinaryTrusted, &a.LastUpdate,
				&stateStr, &a.EnrolledAt); err != nil {
				continue
			}
			a.State = models.AgentState(stateStr)
			log.Printf("[monitor] agent %s marked offline (no heartbeat for >90s)", a.AgentID)
			hub.BroadcastBrowsers(models.WSMessage{
				Type:    models.MsgAgentUpdate,
				AgentID: a.AgentID,
				Data:    a,
			})

			// Mark any runs that are still "running" for this agent as partial.
			// This handles hard kills where the agent never got to submit results.
			stuckRows, err := pool.Query(context.Background(),
				`UPDATE scenario_runs
				 SET status = 'partial', completed_at = NOW()
				 WHERE agent_id = $1 AND status = 'running'
				 RETURNING id, scenario_id`,
				a.AgentID,
			)
			if err == nil {
				for stuckRows.Next() {
					var runID, scenID string
					stuckRows.Scan(&runID, &scenID)
					log.Printf("[monitor] run %s marked partial (agent %s went offline)", runID, a.AgentID)
					hub.BroadcastBrowsers(models.WSMessage{
						Type:    models.MsgScenarioResult,
						AgentID: a.AgentID,
						Data: map[string]interface{}{
							"runId":      runID,
							"scenarioId": scenID,
							"agentId":    a.AgentID,
							"status":     "partial",
						},
					})
				}
				stuckRows.Close()
			}
		}
		rows.Close()
	}
}

// enrollmentModeFromEnv reads BAS_ENROLLMENT_MODE: "secret" (default, the shared secret enrols) or "token"
// (single-use per-agent tokens). Anything else stops the server rather than silently weakening enrolment.
func enrollmentModeFromEnv() string {
	switch m := strings.ToLower(strings.TrimSpace(os.Getenv("BAS_ENROLLMENT_MODE"))); m {
	case "", api.EnrollmentModeSecret:
		return api.EnrollmentModeSecret
	case api.EnrollmentModeToken:
		log.Println("[*] enrollment mode: token (single-use per-agent tokens; the shared secret no longer enrols agents)")
		return api.EnrollmentModeToken
	default:
		log.Fatalf("[FATAL] BAS_ENROLLMENT_MODE=%q is not valid: use \"secret\" or \"token\"", m)
		return ""
	}
}
