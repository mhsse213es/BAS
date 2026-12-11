package hdfs

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"audspect/agent/dbprobe/nosql"
)

func containerPath(name string) string { return fixtureRoot + "/" + name }

// SeedContainer creates a throwaway directory under fixtureRoot. HDFS has
// no user/role-creation API over WebHDFS (unlike the other five engines'
// ACL/role systems): the throwaway identity AttemptCorruption asserts is a
// pre-provisioned, fixed OS-level user (see throwawayUser), not something
// this adapter creates per run.
func (a *Adapter) SeedContainer(ctx context.Context, c nosql.Container) error {
	var ok struct {
		Boolean bool `json:"boolean"`
	}
	if err := a.request(ctx, "PUT", containerPath(c.Name), a.user, url.Values{"op": {"MKDIRS"}}, &ok); err != nil {
		return fmt.Errorf("hdfs: seed: mkdirs %q: %w", c.Name, err)
	}
	if !ok.Boolean {
		return fmt.Errorf("hdfs: seed: mkdirs %q: NameNode reported failure", c.Name)
	}
	return nil
}

func (a *Adapter) CleanupContainer(ctx context.Context, c nosql.Container) (nosql.CleanupResult, error) {
	res := nosql.CleanupResult{}
	path := containerPath(c.Name)
	label := "directory:" + path

	var ok struct {
		Boolean bool `json:"boolean"`
	}
	err := a.request(ctx, "DELETE", path, a.user, url.Values{"op": {"DELETE"}, "recursive": {"true"}}, &ok)
	switch {
	case err != nil:
		res.Residual = append(res.Residual, label)
		res.Error = err.Error()
	case !ok.Boolean:
		res.Residual = append(res.Residual, label)
		res.Error = "NameNode reported DELETE failure"
	default:
		if still, verr := a.pathExists(ctx, path); verr != nil {
			res.Residual = append(res.Residual, label)
			res.Error = verr.Error()
		} else if still {
			res.Residual = append(res.Residual, label)
		} else {
			res.Removed = append(res.Removed, label)
		}
	}
	return res, nil
}

func (a *Adapter) pathExists(ctx context.Context, path string) (bool, error) {
	err := a.request(ctx, "GET", path, a.user, url.Values{"op": {"GETFILESTATUS"}}, nil)
	if err == nil {
		return true, nil
	}
	var he *httpError
	if errors.As(err, &he) && he.status == 404 {
		return false, nil
	}
	return false, err
}
