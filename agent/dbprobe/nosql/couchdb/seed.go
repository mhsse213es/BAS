package couchdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

// userDocID derives this run's throwaway _users document id from the
// container name, so SeedContainer and CleanupContainer always agree on it
// without the adapter having to persist extra state across a restart.
func userDocID(containerName string) string { return "org.couchdb.user:bas-dbsim-user-" + containerName }
func userName(containerName string) string  { return "bas-dbsim-user-" + containerName }

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("couchdb: generate throwaway password: %w", err)
	}
	return hex.EncodeToString(b), nil
}

type putResponse struct {
	OK  bool   `json:"ok"`
	ID  string `json:"id"`
	Rev string `json:"rev"`
}

// SeedContainer creates a throwaway database (c.Name), a throwaway user
// document in _users, and restricts the throwaway database's _security to
// that user only. AttemptCorruption must use that user, never the
// administrative credential Connect established, so the corruption attempt
// demonstrates a least-privilege outcome. CouchDB has no role/grant object
// to create (unlike Elasticsearch): a database's own _security member list
// is the whole authorization model here.
func (a *Adapter) SeedContainer(ctx context.Context, c nosql.Container) error {
	if err := a.adminJSON(ctx, "PUT", "/"+c.Name, nil, nil); err != nil {
		return fmt.Errorf("couchdb: seed: create database %q: %w", c.Name, err)
	}

	pass, err := randomPassword()
	if err != nil {
		return err
	}
	user := userName(c.Name)
	userBody := map[string]any{"name": user, "password": pass, "roles": []string{}, "type": "user"}
	var put putResponse
	if err := a.adminJSON(ctx, "PUT", "/_users/"+userDocID(c.Name), userBody, &put); err != nil {
		return fmt.Errorf("couchdb: seed: create user %q: %w", user, err)
	}

	security := map[string]any{
		"members": map[string]any{"names": []string{user}, "roles": []string{}},
		"admins":  map[string]any{"names": []string{}, "roles": []string{}},
	}
	if err := a.adminJSON(ctx, "PUT", "/"+c.Name+"/_security", security, nil); err != nil {
		return fmt.Errorf("couchdb: seed: set _security on %q: %w", c.Name, err)
	}

	a.runUser, a.runPass, a.runUserRev = user, pass, put.Rev
	return nil
}

// CleanupContainer removes the throwaway user and database created by
// SeedContainer, and verifies each is actually gone. A residual object is a
// safety incident and must never be reported as a clean teardown.
func (a *Adapter) CleanupContainer(ctx context.Context, c nosql.Container) (nosql.CleanupResult, error) {
	res := nosql.CleanupResult{}
	userPath := "/_users/" + userDocID(c.Name)

	if err := a.deleteAndVerifyGone(ctx, userPath+"?rev="+a.runUserRev, userPath); err != nil {
		res.Residual = append(res.Residual, "user:"+userName(c.Name))
		res.Error = err.Error()
	} else {
		res.Removed = append(res.Removed, "user:"+userName(c.Name))
	}

	if err := a.deleteAndVerifyGone(ctx, "/"+c.Name, "/"+c.Name); err != nil {
		res.Residual = append(res.Residual, "database:"+c.Name)
		res.Error = err.Error()
	} else {
		res.Removed = append(res.Removed, "database:"+c.Name)
	}

	a.runUser, a.runPass, a.runUserRev = "", "", ""
	return res, nil
}

// deleteAndVerifyGone issues a DELETE at deletePath, then confirms the
// object is gone by GETting verifyPath and expecting 404.
func (a *Adapter) deleteAndVerifyGone(ctx context.Context, deletePath, verifyPath string) error {
	status, body, err := a.doRequest(ctx, "DELETE", deletePath, a.user, a.password, nil)
	if err != nil {
		return err
	}
	if status != 200 && status != 404 {
		return fmt.Errorf("delete %s: status %d: %s", deletePath, status, string(body))
	}
	vStatus, vBody, err := a.doRequest(ctx, "GET", verifyPath, a.user, a.password, nil)
	if err != nil {
		return err
	}
	if vStatus != 404 {
		return fmt.Errorf("verify %s gone: still present (status %d): %s", verifyPath, vStatus, string(vBody))
	}
	return nil
}
