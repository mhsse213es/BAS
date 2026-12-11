package hdfs

import (
	"context"
	"errors"
	"fmt"
	"net/url"
)

// AttemptCorruption asserts throwawayUser (never the administrative
// credential Connect established) and attempts to CREATE a marker-tagged
// file under the named protected path. Unlike the other five engines,
// there is no password to authenticate this identity with: WebHDFS's
// simple security mode enforces nothing beyond the NameNode's own POSIX
// permission (or Ranger policy) check against the asserted user.name, so
// this probe genuinely tests that enforcement layer, not a credential.
func (a *Adapter) AttemptCorruption(ctx context.Context, protectedContainer, marker string) (denied bool, err error) {
	path := "/" + protectedContainer + "/bas-dbsim-marker"
	createErr := a.write(ctx, path, throwawayUser, url.Values{"op": {"CREATE"}, "overwrite": {"true"}}, []byte(marker+"-CORRUPT"))
	if createErr == nil {
		return false, nil
	}
	var he *httpError
	if errors.As(createErr, &he) && (he.exception == "AccessControlException" || he.status == 403) {
		return true, nil
	}
	return false, fmt.Errorf("hdfs: attempt corruption: %w", createErr)
}
