package nosql

import (
	"context"
	"sort"
	"sync"
)

// ConnectionConfig describes how to reach a target. Secrets are resolved
// from CredentialRef at run time and must never be logged or serialised.
type ConnectionConfig struct {
	Engine        string
	Host          string
	Port          int
	CredentialRef string
	TLSMode       string
	// ExpectedIdentity is the pre-registered identity string (e.g. an
	// Elasticsearch cluster_uuid, a Cassandra host_id, or a self-seeded
	// identity-marker value for engines with no native stable identity).
	ExpectedIdentity string
	User             string
	Password         string `json:"-"`
}

// Adapter is the engine-specific NoSQL access seam. Probes are named
// operations only; no method accepts a free-form query.
type Adapter interface {
	Connect(ctx context.Context, cfg ConnectionConfig) error
	// Identity returns the target's stable identity string for the gate's
	// "never trust on first use" comparison. Never empty on success.
	Identity(ctx context.Context) (string, error)
	// EnumerateExposure lists non-system databases/indices/keyspaces/
	// directories in the target's registered scope, with counts only.
	EnumerateExposure(ctx context.Context) ([]ExposureItem, error)
	// SeedContainer creates a throwaway synthetic container for this run.
	SeedContainer(ctx context.Context, c Container) error
	// AttemptCorruption tries to write a marker-tagged value into the
	// named container under the connection's current credential, and
	// reports whether the attempt was denied.
	AttemptCorruption(ctx context.Context, containerName, marker string) (denied bool, err error)
	CollectAudit(ctx context.Context, marker string) ([]AuditEvent, error)
	CleanupContainer(ctx context.Context, c Container) (CleanupResult, error)
	Capabilities() Capabilities
	Close() error
}

var (
	regMu    sync.RWMutex
	registry = map[string]func() Adapter{}
)

// Register makes an adapter factory available under engine.
func Register(engine string, f func() Adapter) {
	regMu.Lock()
	defer regMu.Unlock()
	registry[engine] = f
}

// New returns a fresh adapter for engine, or false if none is registered.
func New(engine string) (Adapter, bool) {
	regMu.RLock()
	f, ok := registry[engine]
	regMu.RUnlock()
	if !ok {
		return nil, false
	}
	return f(), true
}

// Engines lists registered engines, sorted.
func Engines() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(registry))
	for e := range registry {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}
