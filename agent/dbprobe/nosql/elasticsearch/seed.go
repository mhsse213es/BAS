package elasticsearch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

// roleFor and userFor derive this run's throwaway role/user names from the
// container name, so SeedContainer and CleanupContainer always agree on them
// without the adapter having to persist extra state across a restart.
func roleFor(containerName string) string { return "bas-dbsim-role-" + containerName }
func userFor(containerName string) string { return "bas-dbsim-user-" + containerName }

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("elasticsearch: generate throwaway password: %w", err)
	}
	// Elasticsearch requires a minimum-length password; 48 hex chars clears it
	// with room to spare and needs no character-class bookkeeping.
	return hex.EncodeToString(b), nil
}

// SeedContainer creates a throwaway index (c.Name) plus a throwaway security
// role scoped ONLY to that index and a throwaway user holding that role.
// AttemptCorruption must use that user, never the administrative credential
// Connect established, so the corruption attempt demonstrates a
// least-privilege outcome.
func (a *Adapter) SeedContainer(ctx context.Context, c nosql.Container) error {
	if err := a.adminJSON(ctx, "PUT", "/"+c.Name, nil, nil); err != nil {
		return fmt.Errorf("elasticsearch: seed: create index %q: %w", c.Name, err)
	}

	role := roleFor(c.Name)
	roleBody := map[string]any{
		"indices": []map[string]any{{
			"names":      []string{c.Name},
			"privileges": []string{"read", "write"},
		}},
	}
	if err := a.adminJSON(ctx, "PUT", "/_security/role/"+role, roleBody, nil); err != nil {
		return fmt.Errorf("elasticsearch: seed: create role %q: %w", role, err)
	}

	pass, err := randomPassword()
	if err != nil {
		return err
	}
	user := userFor(c.Name)
	userBody := map[string]any{"password": pass, "roles": []string{role}}
	if err := a.adminJSON(ctx, "PUT", "/_security/user/"+user, userBody, nil); err != nil {
		return fmt.Errorf("elasticsearch: seed: create user %q: %w", user, err)
	}
	a.runUser, a.runPass = user, pass
	return nil
}

// CleanupContainer removes the throwaway user, role and index created by
// SeedContainer, and verifies each is actually gone. A residual object is a
// safety incident and must never be reported as a clean teardown.
func (a *Adapter) CleanupContainer(ctx context.Context, c nosql.Container) (nosql.CleanupResult, error) {
	role, user := roleFor(c.Name), userFor(c.Name)
	res := nosql.CleanupResult{}

	if err := a.deleteAndVerifyGone(ctx, "/_security/user/"+user, "GET", "/_security/user/"+user); err != nil {
		res.Residual = append(res.Residual, "user:"+user)
		res.Error = err.Error()
	} else {
		res.Removed = append(res.Removed, "user:"+user)
	}

	if err := a.deleteAndVerifyGone(ctx, "/_security/role/"+role, "GET", "/_security/role/"+role); err != nil {
		res.Residual = append(res.Residual, "role:"+role)
		res.Error = err.Error()
	} else {
		res.Removed = append(res.Removed, "role:"+role)
	}

	if err := a.deleteAndVerifyGone(ctx, "/"+c.Name, "HEAD", "/"+c.Name); err != nil {
		res.Residual = append(res.Residual, "index:"+c.Name)
		res.Error = err.Error()
	} else {
		res.Removed = append(res.Removed, "index:"+c.Name)
	}

	a.runUser, a.runPass = "", ""
	return res, nil
}

// deleteAndVerifyGone issues a DELETE at deletePath, then confirms the object
// is gone by requesting verifyMethod/verifyPath and expecting 404.
func (a *Adapter) deleteAndVerifyGone(ctx context.Context, deletePath, verifyMethod, verifyPath string) error {
	status, body, err := a.doRequest(ctx, "DELETE", deletePath, a.user, a.password, nil)
	if err != nil {
		return err
	}
	if status != 200 && status != 404 {
		return fmt.Errorf("delete %s: status %d: %s", deletePath, status, string(body))
	}
	vStatus, vBody, err := a.doRequest(ctx, verifyMethod, verifyPath, a.user, a.password, nil)
	if err != nil {
		return err
	}
	if vStatus != 404 {
		return fmt.Errorf("verify %s gone: still present (status %d): %s", verifyPath, vStatus, string(vBody))
	}
	return nil
}
