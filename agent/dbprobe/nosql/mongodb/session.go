// Package mongodb implements nosql.Adapter for MongoDB
// (docs/dbsim-nosql-madcat-plan.md Phase 4) via the official pure-Go driver
// (no cgo, so the agent's CGO_ENABLED=0 cross-compile is unaffected).
package mongodb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"

	"audspect/agent/dbprobe/nosql"
)

type mongoConn interface {
	RunCommand(ctx context.Context, db string, cmd bson.D, out any) error
	InsertOne(ctx context.Context, db, coll string, doc bson.M) error
	ListDatabaseNames(ctx context.Context) ([]string, error)
	ListCollectionNames(ctx context.Context, db string) ([]string, error)
	Ping(ctx context.Context) error
	Disconnect(ctx context.Context) error
}

type mongoClientConn struct{ client *mongo.Client }

func (c *mongoClientConn) RunCommand(ctx context.Context, db string, cmd bson.D, out any) error {
	sr := c.client.Database(db).RunCommand(ctx, cmd)
	if out == nil {
		return sr.Err()
	}
	return sr.Decode(out)
}

func (c *mongoClientConn) InsertOne(ctx context.Context, db, coll string, doc bson.M) error {
	_, err := c.client.Database(db).Collection(coll).InsertOne(ctx, doc)
	return err
}

func (c *mongoClientConn) ListDatabaseNames(ctx context.Context) ([]string, error) {
	return c.client.ListDatabaseNames(ctx, bson.D{})
}

func (c *mongoClientConn) ListCollectionNames(ctx context.Context, db string) ([]string, error) {
	return c.client.Database(db).ListCollectionNames(ctx, bson.D{})
}

func (c *mongoClientConn) Ping(ctx context.Context) error {
	return c.client.Ping(ctx, readpref.Primary())
}

func (c *mongoClientConn) Disconnect(ctx context.Context) error {
	return c.client.Disconnect(ctx)
}

func dialMongo(host string, port int, tlsMode, user, pass, authSource string) (mongoConn, error) {
	opts := options.Client().SetHosts([]string{fmt.Sprintf("%s:%d", host, port)})
	if user != "" {
		opts.SetAuth(options.Credential{Username: user, Password: pass, AuthSource: authSource})
	}
	if tlsMode != "disable" {
		tlsCfg, err := nosql.TLSConfig(tlsMode)
		if err != nil {
			return nil, err
		}
		opts.SetTLSConfig(tlsCfg)
	}
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, err
	}
	conn := &mongoClientConn{client: client}
	if err := conn.Ping(context.Background()); err != nil {
		_ = conn.Disconnect(context.Background())
		return nil, err
	}
	return conn, nil
}

func userFor(containerName string) string { return "bas-dbsim-user-" + containerName }

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("mongodb: generate throwaway password: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func roleFor(containerName string) string { return "bas-dbsim-role-" + containerName }

func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("mongodb: generate identity marker: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
