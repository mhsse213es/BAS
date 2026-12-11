package mongodb

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
)

type runCall struct {
	db  string
	cmd bson.D
}

type insertCall struct {
	db, coll string
	doc      bson.M
}

type scriptedRun struct {
	matchKey string
	db       string // empty matches any db
	err      error
	result   any
}

type fakeConn struct {
	runCalls    []runCall
	runScripts  []scriptedRun
	insertCalls []insertCall
	insertErr   map[string]error // keyed by "db.coll"

	identityExisting string // non-empty simulates the marker already existing
	identityErr      error

	listDatabaseNames    []string
	listDatabaseNamesErr error
	listCollectionNames  map[string][]string

	dialedUser, dialedPass, dialedAuthSource string
	disconnected                             bool
}

func (f *fakeConn) RunCommand(_ context.Context, db string, cmd bson.D, out any) error {
	f.runCalls = append(f.runCalls, runCall{db, cmd})
	key := cmd[0].Key

	if key == "findAndModify" {
		if f.identityErr != nil {
			return f.identityErr
		}
		res, ok := out.(*findAndModifyResult)
		if !ok {
			return fmt.Errorf("fakeConn: unexpected out type %T for findAndModify", out)
		}
		if f.identityExisting != "" {
			res.Value.ID, res.Value.Value = identityDocID, f.identityExisting
			return nil
		}
		// Simulate an insert: echo back whatever seed value the caller
		// generated, exactly as a real upsert-with-new:true would.
		var parsed struct {
			Update struct {
				SetOnInsert struct {
					ID    string `bson:"_id"`
					Value string `bson:"value"`
				} `bson:"$setOnInsert"`
			} `bson:"update"`
		}
		raw, err := bson.Marshal(cmd)
		if err != nil {
			return err
		}
		if err := bson.Unmarshal(raw, &parsed); err != nil {
			return err
		}
		res.Value.ID, res.Value.Value = parsed.Update.SetOnInsert.ID, parsed.Update.SetOnInsert.Value
		return nil
	}

	for _, s := range f.runScripts {
		if s.matchKey != key {
			continue
		}
		if s.db != "" && s.db != db {
			continue
		}
		if s.err != nil {
			return s.err
		}
		if out != nil && s.result != nil {
			raw, err := bson.Marshal(s.result)
			if err != nil {
				return err
			}
			return bson.Unmarshal(raw, out)
		}
		return nil
	}
	// Commands with no script (createRole, createUser, dropUser, dropRole,
	// dropDatabase, ...) default to success: tests opt into failure or a
	// specific decoded result by scripting it explicitly.
	return nil
}

func (f *fakeConn) InsertOne(_ context.Context, db, coll string, doc bson.M) error {
	f.insertCalls = append(f.insertCalls, insertCall{db, coll, doc})
	if err, ok := f.insertErr[db+"."+coll]; ok {
		return err
	}
	return nil
}

func (f *fakeConn) ListDatabaseNames(context.Context) ([]string, error) {
	return f.listDatabaseNames, f.listDatabaseNamesErr
}

func (f *fakeConn) ListCollectionNames(_ context.Context, db string) ([]string, error) {
	return f.listCollectionNames[db], nil
}

func (f *fakeConn) Ping(context.Context) error { return nil }

func (f *fakeConn) Disconnect(context.Context) error {
	f.disconnected = true
	return nil
}

func newTestAdapter(conn *fakeConn) *Adapter {
	a := &Adapter{host: "mongo.invalid", port: 27017, tlsMode: "disable", conn: conn}
	a.dial = func(host string, port int, tlsMode, user, pass, authSource string) (mongoConn, error) {
		conn.dialedUser, conn.dialedPass, conn.dialedAuthSource = user, pass, authSource
		return conn, nil
	}
	return a
}
