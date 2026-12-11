// Package redis implements nosql.Adapter for Redis
// (docs/dbsim-nosql-madcat-plan.md Phase 5) via go-redis/v9, a pure-Go
// client (no cgo, so the agent's CGO_ENABLED=0 cross-compile is unaffected).
package redis

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	goredis "github.com/redis/go-redis/v9"

	"audspect/agent/dbprobe/nosql"
)

type redisConn interface {
	SetIdentityIfAbsent(ctx context.Context, key, seed string) (string, error)
	Scan(ctx context.Context, cursor uint64, count int64) (keys []string, next uint64, err error)
	DBSize(ctx context.Context) (int64, error)
	Set(ctx context.Context, key, value string) error
	Del(ctx context.Context, keys ...string) (int64, error)
	Exists(ctx context.Context, keys ...string) (int64, error)
	ACLAvailable(ctx context.Context) bool
	ACLSetUser(ctx context.Context, username string, rules ...string) error
	ACLDelUser(ctx context.Context, username string) error
	ACLUsers(ctx context.Context) ([]string, error)
	Close() error
}

type redisClientConn struct{ client *goredis.Client }

func (c *redisClientConn) SetIdentityIfAbsent(ctx context.Context, key, seed string) (string, error) {
	prev, err := c.client.SetArgs(ctx, key, seed, goredis.SetArgs{Mode: "NX", Get: true}).Result()
	if err == goredis.Nil {
		return seed, nil
	}
	if err != nil {
		return "", err
	}
	return prev, nil
}

func (c *redisClientConn) Scan(ctx context.Context, cursor uint64, count int64) ([]string, uint64, error) {
	return c.client.Scan(ctx, cursor, "", count).Result()
}

func (c *redisClientConn) DBSize(ctx context.Context) (int64, error) {
	return c.client.DBSize(ctx).Result()
}

func (c *redisClientConn) Set(ctx context.Context, key, value string) error {
	return c.client.Set(ctx, key, value, 0).Err()
}

func (c *redisClientConn) Del(ctx context.Context, keys ...string) (int64, error) {
	return c.client.Del(ctx, keys...).Result()
}

func (c *redisClientConn) Exists(ctx context.Context, keys ...string) (int64, error) {
	return c.client.Exists(ctx, keys...).Result()
}

func (c *redisClientConn) ACLAvailable(ctx context.Context) bool {
	_, err := c.client.ACLWhoAmI(ctx).Result()
	return err == nil
}

func (c *redisClientConn) ACLSetUser(ctx context.Context, username string, rules ...string) error {
	return c.client.ACLSetUser(ctx, username, rules...).Err()
}

func (c *redisClientConn) ACLDelUser(ctx context.Context, username string) error {
	_, err := c.client.ACLDelUser(ctx, username).Result()
	return err
}

func (c *redisClientConn) ACLUsers(ctx context.Context) ([]string, error) {
	return c.client.ACLUsers(ctx).Result()
}

func (c *redisClientConn) Close() error { return c.client.Close() }

func dialRedis(host string, port int, tlsMode, user, pass string) (redisConn, error) {
	opts := &goredis.Options{Addr: fmt.Sprintf("%s:%d", host, port)}
	if user != "" {
		opts.Username = user
	}
	if pass != "" {
		opts.Password = pass
	}
	if tlsMode != "disable" {
		tlsCfg, err := nosql.TLSConfig(tlsMode)
		if err != nil {
			return nil, err
		}
		opts.TLSConfig = tlsCfg
	}
	client := goredis.NewClient(opts)
	if err := client.Ping(context.Background()).Err(); err != nil {
		_ = client.Close()
		return nil, err
	}
	return &redisClientConn{client: client}, nil
}

func userFor(containerName string) string { return "bas-dbsim-user-" + containerName }

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("redis: generate throwaway password: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("redis: generate identity marker: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
