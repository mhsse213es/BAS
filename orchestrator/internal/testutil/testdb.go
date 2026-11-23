package testutil

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/audspect/bas/internal/db"
)

// TestDB is a live Postgres instance backing one or more tests.
type TestDB struct {
	Pool      *pgxpool.Pool
	Container testcontainers.Container
	Cleanup   func()
}

// newTestDB starts a postgres:16-alpine container (matching production —
// see packaging/compose/docker-compose.yml), applies the real schema via
// db.EnsureSchema + db.EnsureContentSchema + db.EnsureExerciseSchema, and returns a ready harness.
func newTestDB(ctx context.Context) (*TestDB, error) {
	// Bounded so a Docker/WSL2 networking stall during container startup or
	// the initial connection fails fast with a clear error instead of
	// hanging the test process indefinitely at near-zero CPU -- observed
	// repeatedly under heavy Docker Desktop memory pressure. The container's
	// own wait strategy below already caps log-wait at 60s, but everything
	// after that (connection string, pool connect, ping, schema setup) ran
	// under the caller's unbounded context with nothing to time it out.
	// 3 minutes is generous headroom over normal setup (seconds to low tens
	// of seconds) while still failing far faster than a silent 10+ minute hang.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	container, err := tcpostgres.Run(ctx, "postgres:16-alpine",
		tcpostgres.WithDatabase("bas_test"),
		tcpostgres.WithUsername("bas_test"),
		tcpostgres.WithPassword("bas_test"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("testutil: start postgres container: %w", err)
	}

	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		// A fresh background context for cleanup, not the (possibly already
		// expired) bounded ctx above -- otherwise the same timeout that
		// caused this failure would also block Terminate, leaking the
		// container instead of cleaning it up.
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: get connection string: %w", err)
	}

	// lock_timeout makes the server abandon any statement that waits on a lock
	// longer than truncateWaitLimit. A TRUNCATE stuck behind a leaked session
	// then returns an error, and truncateTable reports the blocking sessions,
	// without depending on a client-side timer.
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: parse pool config: %w", err)
	}
	poolCfg.ConnConfig.RuntimeParams["lock_timeout"] = "30s"
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: connect pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: ping pool: %w", err)
	}

	if err := db.EnsureSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureSchema: %w", err)
	}
	if err := db.EnsureContentSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureContentSchema: %w", err)
	}
	if err := db.EnsureExerciseSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureExerciseSchema: %w", err)
	}
	if err := db.EnsureIOCSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureIOCSchema: %w", err)
	}
	if err := db.EnsureIOCEnrichmentSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureIOCEnrichmentSchema: %w", err)
	}
	if err := db.EnsureIngestSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureIngestSchema: %w", err)
	}
	if err := db.EnsureAgentGroupSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureAgentGroupSchema: %w", err)
	}
	if err := db.EnsureAgentUninstallSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureAgentUninstallSchema: %w", err)
	}
	if err := db.EnsureContentImportSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureContentImportSchema: %w", err)
	}
	if err := db.EnsureRecoverySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureRecoverySchema: %w", err)
	}
	if err := db.EnsureDBSimRunSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureDBSimRunSchema: %w", err)
	}
	if err := db.EnsureDBSimTargetSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureDBSimTargetSchema: %w", err)
	}
	if err := db.EnsureDBSimJobSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureDBSimJobSchema: %w", err)
	}
	if err := db.EnsureContentRegistrySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureContentRegistrySchema: %w", err)
	}
	if err := db.EnsureContentComponentsSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureContentComponentsSchema: %w", err)
	}
	if err := db.EnsureThreatIdentitySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureThreatIdentitySchema: %w", err)
	}
	if err := db.EnsureEvidenceSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureEvidenceSchema: %w", err)
	}
	if err := db.EnsureGenerationAttemptsSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureGenerationAttemptsSchema: %w", err)
	}
	if err := db.EnsureTCVSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureTCVSchema: %w", err)
	}
	if err := db.EnsureTCFPipelineEventsSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureTCFPipelineEventsSchema: %w", err)
	}
	if err := db.EnsureAdvisorySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureAdvisorySchema: %w", err)
	}
	if err := db.EnsureCloudRunSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureCloudRunSchema: %w", err)
	}
	if err := db.EnsureAPIBASRunSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureAPIBASRunSchema: %w", err)
	}
	if err := db.EnsureAPIBASJobSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureAPIBASJobSchema: %w", err)
	}
	// Mirrors cmd/server: the credential reference columns must exist for the connector read paths.
	if err := db.EnsureSecretStoreSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureSecretStoreSchema: %w", err)
	}
	if err := db.EnsureEmailGWRunSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureEmailGWRunSchema: %w", err)
	}
	if err := db.EnsureKillChainSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureKillChainSchema: %w", err)
	}
	if err := db.EnsurePhishingRunSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsurePhishingRunSchema: %w", err)
	}
	if err := db.EnsureEmailGWCampaignSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureEmailGWCampaignSchema: %w", err)
	}
	if err := db.EnsureEmailGWMetricsSnapshotSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureEmailGWMetricsSnapshotSchema: %w", err)
	}
	if err := db.EnsureCloudCampaignSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureCloudCampaignSchema: %w", err)
	}
	if err := db.EnsureNetworkDiscoverySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureNetworkDiscoverySchema: %w", err)
	}
	if err := db.EnsureNetworkPolicySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureNetworkPolicySchema: %w", err)
	}
	if err := db.EnsureNetworkTopologySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureNetworkTopologySchema: %w", err)
	}
	if err := db.EnsureNetworkControlExpectationSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureNetworkControlExpectationSchema: %w", err)
	}
	if err := db.EnsureDNSSecurityCheckSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureDNSSecurityCheckSchema: %w", err)
	}
	if err := db.EnsureTransportSecurityCheckSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureTransportSecurityCheckSchema: %w", err)
	}
	if err := db.EnsureCloudTopologySchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureCloudTopologySchema: %w", err)
	}
	if err := db.EnsureRemoteAccessImportSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureRemoteAccessImportSchema: %w", err)
	}
	if err := db.EnsureOTSafetyImportSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureOTSafetyImportSchema: %w", err)
	}
	if err := db.EnsureZoneIsolationImportSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureZoneIsolationImportSchema: %w", err)
	}
	if err := db.EnsureRegulatoryObligationSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureRegulatoryObligationSchema: %w", err)
	}
	if err := db.EnsureEvidenceSnapshotSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureEvidenceSnapshotSchema: %w", err)
	}
	if err := db.EnsureTargetScopeImportSchema(ctx, pool); err != nil {
		pool.Close()
		_ = container.Terminate(context.Background())
		return nil, fmt.Errorf("testutil: EnsureTargetScopeImportSchema: %w", err)
	}

	// From here the harness owns the container. If it stops under a running test, say why in that test's own output.
	id := container.GetContainerID()
	if len(id) > 12 {
		id = id[:12]
	}
	stopWatch := watchContainer(container, id, containerWatchInterval, os.Stderr)

	return &TestDB{
		Pool:      pool,
		Container: container,
		Cleanup: func() {
			stopWatch() // before Terminate, so our own shutdown is not reported as a failure
			pool.Close()
			_ = container.Terminate(context.Background())
		},
	}, nil
}

// NewTestDB starts a fresh container scoped to t — terminated automatically
// via t.Cleanup when t finishes. Use for a single test function or a small
// package where sharing a container isn't worth the TestMain boilerplate.
func NewTestDB(t *testing.T) *TestDB {
	t.Helper()
	tdb, err := newTestDB(context.Background())
	if err != nil {
		t.Fatalf("%v", err)
	}
	t.Cleanup(tdb.Cleanup)
	return tdb
}

// MustSharedTestDB starts a container meant to be reused by every test in a
// package's test binary. Call from TestMain — there is no *testing.T
// available there to register cleanup automatically:
//
//	var sharedDB *testutil.TestDB
//
//	func TestMain(m *testing.M) {
//	    sharedDB = testutil.MustSharedTestDB()
//	    code := m.Run()
//	    sharedDB.Cleanup()
//	    os.Exit(code)
//	}
//
// Individual tests should isolate their writes with RunInTx or RunWithPool
// rather than relying on container-per-test isolation.
func MustSharedTestDB() *TestDB {
	tdb, err := newTestDB(context.Background())
	if err != nil {
		panic(err)
	}
	return tdb
}

// RunInTx runs fn inside a transaction that is always rolled back after fn
// returns, isolating the test from any writes it makes. Use for repository
// code that accepts a pgx.Tx.
func (d *TestDB) RunInTx(t *testing.T, fn func(tx pgx.Tx)) {
	t.Helper()
	ctx := context.Background()
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		t.Fatalf("testutil: begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	fn(tx)
}

// RunWithPool runs fn with the raw pool, for code that manages its own
// transactions internally and can't accept an injected pgx.Tx. Truncates
// all public-schema tables after fn returns so the next test starts clean.
// The truncate is deferred (not a plain trailing call) so it still runs when
// fn fails via t.Fatal/t.Fatalf — that unwinds the goroutine with
// runtime.Goexit, which skips everything after fn's call site but still runs
// deferred functions. Without this, a failing fn would leak its DB state into
// every subsequent test in the same run.
func (d *TestDB) RunWithPool(t *testing.T, fn func(pool *pgxpool.Pool)) {
	t.Helper()
	defer truncateAll(t, d.Pool)
	fn(d.Pool)
}

func truncateAll(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	// Bounded: a pool with every connection held must fail the test, not hang the whole binary.
	ctx, cancel := context.WithTimeout(context.Background(), truncateWaitLimit)
	defer cancel()
	rows, err := pool.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`)
	if err != nil {
		t.Fatalf("testutil: list tables: %v", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatalf("testutil: scan table name: %v", err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	truncateTables(t, pool, tables)
	// Truncation wiped the tenants bootstrap row. Restore the invariant
	// EnsureSchema establishes ("a 'default' tenant always exists") so
	// users.tenant_id's FK and its DEFAULT 'default' keep working for every
	// subsequent test in the shared container.
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug, status)
		VALUES ('default', 'Default Tenant', 'default', 'active')
		ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatalf("testutil: reseed default tenant: %v", err)
	}
	// Same problem, same fix, for sla_policy -- EnsureSchema's 4 default
	// severity rows are reference data, not per-test data, but the blanket
	// TRUNCATE above wipes them like any other table. Without this, only
	// the first test in a shared container to touch sla_policy would ever
	// see it populated.
	if _, err := pool.Exec(ctx, `INSERT INTO sla_policy (severity, duration_hours) VALUES
		('Critical', 24), ('High', 72), ('Medium', 168), ('Low', 720)
		ON CONFLICT (severity) DO NOTHING`); err != nil {
		t.Fatalf("testutil: reseed sla_policy: %v", err)
	}
}
