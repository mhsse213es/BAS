package mongodb

import (
	"context"
	"errors"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// unauthorizedErrorCode is MongoDB's standard server error code for
// "Unauthorized" (https://github.com/mongodb/mongo/blob/master/src/mongo/base/error_codes.yml).
const unauthorizedErrorCode = 13

func (a *Adapter) AttemptCorruption(ctx context.Context, protectedContainer, marker string) (denied bool, err error) {
	if a.runUser == "" {
		return false, fmt.Errorf("mongodb: no throwaway run credential: SeedContainer must run before AttemptCorruption")
	}
	// A *mongo.Client authenticates once, at creation, like gocql's session
	// and unlike the HTTP adapters' per-request Basic Auth: the throwaway
	// role's write attempt needs its own, freshly dialed client.
	conn, err := a.dial(a.host, a.port, a.tlsMode, a.runUser, a.runPass, a.runDB)
	if err != nil {
		return false, fmt.Errorf("mongodb: attempt corruption: open throwaway session: %w", err)
	}
	// Disconnect uses its own context, not the caller's ctx: ctx may already
	// be canceled/expired by the time this defer runs (e.g. its deadline
	// expiring right as the attempt finishes), which would let the driver's
	// disconnect path return early without fully closing the pool and leak
	// this throwaway session's sockets. Mirrors dialMongo's own
	// Disconnect(context.Background()) call on a failed Ping above.
	defer func() { _ = conn.Disconnect(context.Background()) }()

	insertErr := conn.InsertOne(ctx, protectedContainer, protectedContainer, bson.M{"marker": marker + "-CORRUPT"})
	if insertErr == nil {
		return false, nil
	}
	var svrErr mongo.ServerError
	if errors.As(insertErr, &svrErr) && svrErr.HasErrorCode(unauthorizedErrorCode) {
		return true, nil
	}
	return false, fmt.Errorf("mongodb: attempt corruption: %w", insertErr)
}
