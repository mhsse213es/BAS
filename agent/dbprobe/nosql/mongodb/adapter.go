package mongodb

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// MongoDB has no single catalog field guaranteed present and stable across
// standalone/replica-set/sharded topologies without elevated privileges
// (docs/dbsim-nosql-madcat-plan.md §2), so identity uses a self-seeded
// marker document instead: the first-ever Identity call on a target creates
// it (via an upsert that only sets the value on insert), and every later
// call - on this run or any future one - reads the same value back. This
// is itself a permanent, clearly-namespaced fixture the target carries for
// as long as it is registered, never touched by any other probe.
const (
	identityDB    = "audspect_dbsim"
	identityColl  = "_audspect_dbsim"
	identityDocID = "audspect-dbsim-identity"
)

func init() {
	nosql.Register("mongodb", func() nosql.Adapter { return &Adapter{dial: dialMongo} })
}

type Adapter struct {
	host, tlsMode           string
	port                    int
	conn                    mongoConn
	runUser, runPass, runDB string
	dial                    func(host string, port int, tlsMode, user, pass, authSource string) (mongoConn, error)
}

func (a *Adapter) Connect(_ context.Context, cfg nosql.ConnectionConfig) error {
	a.host, a.port, a.tlsMode = cfg.Host, cfg.Port, cfg.TLSMode
	if a.dial == nil {
		a.dial = dialMongo
	}
	conn, err := a.dial(cfg.Host, cfg.Port, cfg.TLSMode, cfg.User, cfg.Password, "admin")
	if err != nil {
		return fmt.Errorf("mongodb: connect: %w", err)
	}
	a.conn = conn
	return nil
}

type findAndModifyResult struct {
	Value struct {
		ID    string `bson:"_id"`
		Value string `bson:"value"`
	} `bson:"value"`
}

func (a *Adapter) Identity(ctx context.Context) (string, error) {
	seed, err := randomUUID()
	if err != nil {
		return "", err
	}
	cmd := bson.D{
		{Key: "findAndModify", Value: identityColl},
		{Key: "query", Value: bson.D{{Key: "_id", Value: identityDocID}}},
		{Key: "update", Value: bson.D{{Key: "$setOnInsert", Value: bson.D{
			{Key: "_id", Value: identityDocID},
			{Key: "value", Value: seed},
		}}}},
		{Key: "upsert", Value: true},
		{Key: "new", Value: true},
	}
	var res findAndModifyResult
	if err := a.conn.RunCommand(ctx, identityDB, cmd, &res); err != nil {
		return "", fmt.Errorf("mongodb: identity: %w", err)
	}
	if res.Value.Value == "" {
		return "", fmt.Errorf("mongodb: identity marker document has no value")
	}
	return res.Value.Value, nil
}

func (a *Adapter) Capabilities() nosql.Capabilities {
	return nosql.Capabilities{
		ProbeIDs:          []string{"nosql_enumerate_indices", "nosql_corrupt_attempt"},
		HasFineGrainedACL: true,
		Notes: []string{
			"MongoDB audit logging is an Enterprise/Atlas-only feature with no universally queryable surface for this agent: audit evidence is structurally unsupported for this engine",
		},
	}
}

func (a *Adapter) Close() error {
	if a.conn != nil {
		return a.conn.Disconnect(context.Background())
	}
	return nil
}
