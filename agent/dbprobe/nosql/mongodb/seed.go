package mongodb

import (
	"context"
	"errors"
	"fmt"

	"audspect/agent/dbprobe/nosql"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// MongoDB server error codes (https://www.mongodb.com/docs/manual/reference/error-codes/)
// for an already-removed object -- not a failure on a retried cleanup, the
// same "drop ... if exists" idempotency Cassandra's DROP ROLE/KEYSPACE IF
// EXISTS gets for free.
const (
	mongoErrUserNotFound = 11
	mongoErrRoleNotFound = 31
)

// mongoErrCode reports whether err is (or wraps) a mongo.CommandError with
// the given server error code.
func mongoErrCode(err error, code int32) bool {
	var ce mongo.CommandError
	return errors.As(err, &ce) && ce.Code == code
}

func (a *Adapter) SeedContainer(ctx context.Context, c nosql.Container) error {
	// A write implicitly creates the throwaway database and collection; Mongo
	// has no separate "create database" DDL the way CQL requires one.
	if err := a.conn.InsertOne(ctx, c.Name, c.Name, bson.M{"bas_dbsim_seed": true}); err != nil {
		return fmt.Errorf("mongodb: seed: insert seed document: %w", err)
	}

	pass, err := randomPassword()
	if err != nil {
		return err
	}
	user := userFor(c.Name)
	role := roleFor(c.Name)

	createRole := bson.D{
		{Key: "createRole", Value: role},
		{Key: "privileges", Value: bson.A{
			bson.D{
				{Key: "resource", Value: bson.D{{Key: "db", Value: c.Name}, {Key: "collection", Value: c.Name}}},
				{Key: "actions", Value: bson.A{"find", "insert", "update"}},
			},
		}},
		{Key: "roles", Value: bson.A{}},
	}
	if err := a.conn.RunCommand(ctx, c.Name, createRole, nil); err != nil {
		return fmt.Errorf("mongodb: seed: create role %q: %w", role, err)
	}

	createUser := bson.D{
		{Key: "createUser", Value: user},
		{Key: "pwd", Value: pass},
		{Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: role}, {Key: "db", Value: c.Name}}}},
	}
	if err := a.conn.RunCommand(ctx, c.Name, createUser, nil); err != nil {
		return fmt.Errorf("mongodb: seed: create user %q: %w", user, err)
	}

	a.runUser, a.runPass, a.runDB = user, pass, c.Name
	return nil
}

func (a *Adapter) CleanupContainer(ctx context.Context, c nosql.Container) (nosql.CleanupResult, error) {
	res := nosql.CleanupResult{}
	user := userFor(c.Name)
	role := roleFor(c.Name)

	if err := a.conn.RunCommand(ctx, c.Name, bson.D{{Key: "dropUser", Value: user}}, nil); err != nil && !mongoErrCode(err, mongoErrUserNotFound) {
		res.Residual = append(res.Residual, "user:"+user)
		res.Error = err.Error()
	} else if still, verr := a.userExists(ctx, c.Name, user); verr != nil {
		res.Residual = append(res.Residual, "user:"+user)
		res.Error = verr.Error()
	} else if still {
		res.Residual = append(res.Residual, "user:"+user)
	} else {
		res.Removed = append(res.Removed, "user:"+user)
	}

	if err := a.conn.RunCommand(ctx, c.Name, bson.D{{Key: "dropRole", Value: role}}, nil); err != nil && !mongoErrCode(err, mongoErrRoleNotFound) {
		res.Residual = append(res.Residual, "role:"+role)
		res.Error = err.Error()
	} else if still, verr := a.roleExists(ctx, c.Name, role); verr != nil {
		res.Residual = append(res.Residual, "role:"+role)
		res.Error = verr.Error()
	} else if still {
		res.Residual = append(res.Residual, "role:"+role)
	} else {
		res.Removed = append(res.Removed, "role:"+role)
	}

	if err := a.conn.RunCommand(ctx, c.Name, bson.D{{Key: "dropDatabase", Value: 1}}, nil); err != nil {
		res.Residual = append(res.Residual, "database:"+c.Name)
		res.Error = err.Error()
	} else if still, verr := a.databaseExists(ctx, c.Name); verr != nil {
		res.Residual = append(res.Residual, "database:"+c.Name)
		res.Error = verr.Error()
	} else if still {
		res.Residual = append(res.Residual, "database:"+c.Name)
	} else {
		res.Removed = append(res.Removed, "database:"+c.Name)
	}

	a.runUser, a.runPass, a.runDB = "", "", ""
	return res, nil
}

func (a *Adapter) userExists(ctx context.Context, db, user string) (bool, error) {
	var res struct {
		Users []struct {
			User string `bson:"user"`
		} `bson:"users"`
	}
	if err := a.conn.RunCommand(ctx, db, bson.D{{Key: "usersInfo", Value: user}}, &res); err != nil {
		return false, err
	}
	return len(res.Users) > 0, nil
}

func (a *Adapter) roleExists(ctx context.Context, db, role string) (bool, error) {
	var res struct {
		Roles []struct {
			Role string `bson:"role"`
		} `bson:"roles"`
	}
	if err := a.conn.RunCommand(ctx, db, bson.D{{Key: "rolesInfo", Value: role}}, &res); err != nil {
		return false, err
	}
	return len(res.Roles) > 0, nil
}

func (a *Adapter) databaseExists(ctx context.Context, name string) (bool, error) {
	names, err := a.conn.ListDatabaseNames(ctx)
	if err != nil {
		return false, err
	}
	for _, n := range names {
		if n == name {
			return true, nil
		}
	}
	return false, nil
}
