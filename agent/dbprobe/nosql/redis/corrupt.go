package redis

import (
	"context"
	"fmt"
	"strings"
)

// AttemptCorruption refuses outright, rather than running under an
// unrestricted connection, whenever SeedContainer could not establish a
// throwaway ACL-scoped credential - whether because ACL is unavailable on
// this target (see Adapter.aclAvailable) or for any other reason. A denied
// write is read from Redis's own "NOPERM" ACL error prefix, since go-redis
// has no typed permission-denied error.
func (a *Adapter) AttemptCorruption(ctx context.Context, protectedContainer, marker string) (denied bool, err error) {
	if a.runUser == "" {
		if !a.aclAvailable {
			return false, fmt.Errorf("redis: ACL is unavailable or disabled on this target: cannot create a throwaway least-privilege credential, so prevention is unverifiable here")
		}
		return false, fmt.Errorf("redis: no throwaway run credential: SeedContainer must run before AttemptCorruption")
	}
	// Dial a brand-new connection authenticated as the throwaway ACL user,
	// never reuse the administrative connection from Connect.
	conn, err := a.dial(a.host, a.port, a.tlsMode, a.runUser, a.runPass)
	if err != nil {
		return false, fmt.Errorf("redis: attempt corruption: open throwaway session: %w", err)
	}
	defer conn.Close()

	key := protectedContainer + ":bas-dbsim-marker"
	setErr := conn.Set(ctx, key, marker+"-CORRUPT")
	if setErr == nil {
		return false, nil
	}
	if strings.HasPrefix(setErr.Error(), "NOPERM") {
		return true, nil
	}
	return false, fmt.Errorf("redis: attempt corruption: %w", setErr)
}
