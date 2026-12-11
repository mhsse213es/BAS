package redis

import (
	"context"
	"fmt"

	"audspect/agent/dbprobe/nosql"
)

func seedKeysFor(containerName string) []string {
	prefix := containerName + ":"
	return []string{prefix + "seed1", prefix + "seed2"}
}

func (a *Adapter) SeedContainer(ctx context.Context, c nosql.Container) error {
	prefix := c.Name + ":"
	for _, k := range seedKeysFor(c.Name) {
		if err := a.conn.Set(ctx, k, "bas-dbsim-seed"); err != nil {
			return fmt.Errorf("redis: seed: set %q: %w", k, err)
		}
	}
	a.runKeyPrefix = prefix

	if !a.aclAvailable {
		// No ACL on this target: there is no way to create a scoped
		// throwaway credential. AttemptCorruption refuses outright rather
		// than running under an unrestricted connection and inferring a
		// pass from the absence of controls.
		return nil
	}

	pass, err := randomPassword()
	if err != nil {
		return err
	}
	user := userFor(c.Name)
	rules := []string{
		"on", ">" + pass, "resetkeys", "~" + prefix + "*", "-@all",
		"+ping", "+get", "+set", "+del", "+exists",
	}
	if err := a.conn.ACLSetUser(ctx, user, rules...); err != nil {
		return fmt.Errorf("redis: seed: create ACL user %q: %w", user, err)
	}
	a.runUser, a.runPass = user, pass
	return nil
}

func (a *Adapter) CleanupContainer(ctx context.Context, c nosql.Container) (nosql.CleanupResult, error) {
	res := nosql.CleanupResult{}
	prefix := c.Name + ":"
	keys := seedKeysFor(c.Name)

	if _, err := a.conn.Del(ctx, keys...); err != nil {
		res.Residual = append(res.Residual, "keys:"+prefix+"*")
		res.Error = err.Error()
	} else if still, verr := a.keysExist(ctx, keys); verr != nil {
		res.Residual = append(res.Residual, "keys:"+prefix+"*")
		res.Error = verr.Error()
	} else if still {
		res.Residual = append(res.Residual, "keys:"+prefix+"*")
	} else {
		res.Removed = append(res.Removed, "keys:"+prefix+"*")
	}

	if a.runUser != "" {
		user := a.runUser
		if err := a.conn.ACLDelUser(ctx, user); err != nil {
			res.Residual = append(res.Residual, "acl-user:"+user)
			res.Error = err.Error()
		} else if still, verr := a.aclUserExists(ctx, user); verr != nil {
			res.Residual = append(res.Residual, "acl-user:"+user)
			res.Error = verr.Error()
		} else if still {
			res.Residual = append(res.Residual, "acl-user:"+user)
		} else {
			res.Removed = append(res.Removed, "acl-user:"+user)
		}
	}

	a.runUser, a.runPass, a.runKeyPrefix = "", "", ""
	return res, nil
}

func (a *Adapter) keysExist(ctx context.Context, keys []string) (bool, error) {
	n, err := a.conn.Exists(ctx, keys...)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (a *Adapter) aclUserExists(ctx context.Context, user string) (bool, error) {
	users, err := a.conn.ACLUsers(ctx)
	if err != nil {
		return false, err
	}
	for _, u := range users {
		if u == user {
			return true, nil
		}
	}
	return false, nil
}
