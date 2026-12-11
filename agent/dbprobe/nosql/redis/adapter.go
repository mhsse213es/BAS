package redis

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

// Redis's INFO-reported run_id changes on every restart by design and
// CLUSTER MYID only exists in cluster mode (docs/dbsim-nosql-madcat-plan.md
// §2), so identity uses the same self-seeded marker pattern as MongoDB: a
// fixed key holds a value set atomically on first use (SET ... NX GET) and
// read back unchanged on every later call, on this run or any future one.
const identityKey = "audspect:dbsim:identity"

func init() {
	nosql.Register("redis", func() nosql.Adapter { return &Adapter{dial: dialRedis} })
}

type Adapter struct {
	host, tlsMode    string
	port             int
	conn             redisConn
	runUser, runPass string
	runKeyPrefix     string
	// aclAvailable is probed once per Connect: Redis before 6.0, or with ACL
	// disabled, has no mechanism to create a scoped throwaway credential at
	// all. SeedContainer then skips ACL user creation and AttemptCorruption
	// refuses outright (see its own doc comment) rather than inferring a
	// pass from the absence of controls.
	aclAvailable bool
	dial         func(host string, port int, tlsMode, user, pass string) (redisConn, error)
}

func (a *Adapter) Connect(ctx context.Context, cfg nosql.ConnectionConfig) error {
	a.host, a.port, a.tlsMode = cfg.Host, cfg.Port, cfg.TLSMode
	if a.dial == nil {
		a.dial = dialRedis
	}
	conn, err := a.dial(cfg.Host, cfg.Port, cfg.TLSMode, cfg.User, cfg.Password)
	if err != nil {
		return fmt.Errorf("redis: connect: %w", err)
	}
	a.conn = conn
	a.aclAvailable = conn.ACLAvailable(ctx)
	return nil
}

func (a *Adapter) Identity(ctx context.Context) (string, error) {
	seed, err := randomUUID()
	if err != nil {
		return "", err
	}
	val, err := a.conn.SetIdentityIfAbsent(ctx, identityKey, seed)
	if err != nil {
		return "", fmt.Errorf("redis: identity: %w", err)
	}
	if val == "" {
		return "", fmt.Errorf("redis: identity marker has no value")
	}
	return val, nil
}

func (a *Adapter) Capabilities() nosql.Capabilities {
	return nosql.Capabilities{
		ProbeIDs:          []string{"nosql_enumerate_indices", "nosql_corrupt_attempt"},
		HasFineGrainedACL: true,
		Notes: []string{
			"Redis has no built-in audit log: audit evidence is structurally unsupported for this engine",
			"If ACL is unavailable or disabled on a given target, the corruption-prevention dimension reports an error rather than inferring a pass from the absence of controls",
		},
	}
}

func (a *Adapter) Close() error {
	if a.conn != nil {
		return a.conn.Close()
	}
	return nil
}
